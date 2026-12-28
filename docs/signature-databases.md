# Signature databases of your own

Debar reads the databases of the signature format `README.md` names. A folder of your own signatures is compiled by `debar-compiler --databases`, or beside the publisher's by `debar update` from the folder `update.own-databases` names. This page says which kinds of file Debar supports, what happens with the others, and what a file-type database of your own changes.

## Supported

| Files | What they hold |
| --- | --- |
| `.cvd`, `.cld`, `.cud` | containers holding the files below. A `.cud`, which no one signs, may hold them as a plain tar archive or as gzip, in one stream or in several one after the other |
| `.hdb`, `.hsb`, `.hdu`, `.hsu` | hashes of whole files |
| `.mdb`, `.msb`, `.mdu`, `.msu` | hashes of the sections of executables |
| `.imp` | hashes of what 32-bit Windows programs import: the MD5, SHA-1 or SHA-256 of the text of their import tables, its length or `*`, and a name |
| `.ndb`, `.ndu` | extended signatures. A body of plain bytes is three bytes or more, or two in a line for one kind of file; in one for Windows executables, two only with the offset `*`, a range or `VI` |
| `.db` | basic signatures: a name, `=` and a body, looked for anywhere in anything |
| `.sdb` | extended signatures, which also change how every web page is matched, below |
| `.ldb`, `.ldu` | logical signatures, but for what the next section lists |
| `.cdb` | signatures on the entries of archives and other containers, on the attachments of mail, [below](#container-signatures-for-mail), and on the files in the addresses of web pages, [below](#container-signatures-for-web-pages) |
| `.zmd`, `.rmd` | archive entry signatures: on the entries of a ZIP, or of a RAR, by name, sizes, encryption, CRC-32 and position |
| `.cbc` | signature programs, but for what the next section lists; one you supply runs only with `matching.unsigned-programs` on |
| `.crb`, `.idb` | certificate rules; icons that logical signatures name |
| `.cat` | Windows security catalogues: signed lists of programs and files to trust, [below](#security-catalogues) |
| `.fp`, `.sfp`, `.ign`, `.ign2` | false positives; signatures to leave out, [below](#ignore-lists) |
| `.pdb`, `.gdb`, `.wdb` | monitored and allowed addresses, which the links in mail are checked against, [below](#lists-of-addresses) |
| `.cfg`, `.ftm` | switches, below; file types |
| `.ioc` | OpenIOC documents: the hashes of files in them, below |

One hash listed more than once at one size is reported under one name. With `matching.potentially-unwanted` on, a hash that `.hdb`, `.hsb`, `.mdb` or `.msb` files list more than once may be reported under another of its names than the reference scanner gives. It is detected all the same.

Alternatives of which one holds no bytes, `(2526|)`, stand for those bytes or none only behind the fixed bytes their part of the body is found by: the first three that stand together in it or, where no three do, the longest run. In `5c5c(2526|)61626364` they stand before them, and a file without `2526` is not detected, as in the scanner the format was written for. Write two signatures, or three fixed bytes before the alternatives.

A macro subsignature, `${minimum-maximum}group$` in a `.ldb` or `.ldu` file, counts the matches of the subsignature before it that a body of its group follows. Its count can differ from that of the scanner the format was written for, in either direction, where:

- a body of a group also stands in another group, under a name or in a subsignature. One shared part is enough (the gaps of a body, `*` and `{n-m}`, divide it into parts): `5e5e` in the group's body `7337*5e5e*316f` and again in a subsignature `5e5e`;
- two bodies of a group match in the same place;
- the bytes one body is found by end those of another, longer ones;
- a match lies where two of the 128 KiB stretches a file is matched in meet, or a body with alternatives, gaps or a boundary class ends at the end of one or of the file;
- a match lies where two stretches of a long text's rewritten form meet, and no signature for text is placed from the end of the file (a plain count can differ there too);
- a line of an `.ftm` file names a group.

A body before a macro, in parts a bounded distance apart, is counted as that scanner counts it: not where more than eight occurrences of one part, too close to the next, follow the one in reach. Without a macro Debar detects such a body.

Databases free of these agreed with that scanner in every comparison made. No signature in the official databases uses a macro.

A logical signature that holds when nothing in it matches, such as one whose whole expression is `0<2`, is reported by that scanner on every script and text file it rewrites, whatever the file holds, when a loaded signature for text is placed from the end of the file. Debar counts the matches first and reports it only where the count is below two. No signature in the official databases holds on nothing.

## Ignore lists

An entry of an `.ign` or `.ign2` file names a signature that is not to detect, in any file of the folder. An entry with the name of a `.fp` line takes that false positive away:

| Entry | What it leaves out |
| --- | --- |
| `Name` | every line of that name |
| `Name:MD5` | the one line of that name whose text, without its line ending, has that MD5 |
| `file:number:Name` | every line of that name; the file and the number are not looked at |

- **The last entry read for a name holds.** `Name` and then `Name:MD5` leaves out the one line, and of two entries with an MD5 for one name only the second counts. Of several files, the one whose name sorts first is read first.
- **An entry whose name is followed by anything but an MD5 is refused**, naming the file and the line: a SHA-256, a digest cut short, nothing. So is an entry without an MD5 after one with an MD5 in the same file: put those without first, or in a file of their own.
- **A name may be written as Debar reports it.** `Name.UNOFFICIAL` and `Name.{1}` leave out the signature `Name`, and `Name` leaves out one written `Name.{1}`. The scanner the format was written for leaves out nothing for an entry `Name.UNOFFICIAL`, `Name.{1}` or `Name.{}`: it looks only for the name without them. If you use one list with both, write the bare name.

## Lists of addresses

The scanner the format was written for can judge two kinds of line in a `.wdb` or `.pdb` file otherwise than Debar:

- **An `X` or `Y` line whose expression ends in alternatives, without the closing part for a path.** Debar always obeys such a line, so the link it allows is not reported. The other scanner can disregard it when another line of the lists, the publisher's included, ends in a longer address, and then reports the link. An example is `X:.+:www\.one\.example|.+:www\.two\.example`. For both to agree, put the alternatives in parentheses and close with the part for a path, `X:(.+\.)?partner\.example([/?].*)?:(.+\.)?(one\.example|two\.example)([/?].*)?`, or write a line for each address.
- **An `R` and an `H` line that both hold for one shown address.** Debar asks the `H` lines first. The other scanner asks the line with the longer ending first, and of two alike the one it read first, so an `R` line can win there. It matters where the shown text holds spaces: with `H:bank.example` and `R:.*bank\.example`, a link to the bank shown as `Log in to bank.example` is not reported by Debar and can be by the other. For both to agree, name a host in an `H` line alone, and write no `R` line that also holds for it.

## Not supported

| Files or signatures | What they hold |
| --- | --- |
| `.yar`, `.yara` | YARA rules; a file holding only comments leaves nothing out |
| `.ioc` | a document that declares an encoding Debar does not know, below |
| `.pwdb` | passwords to try on archives |
| in a `.ldb` or `.ldu` file | a regular expression with a recursion or subroutine call (`(?1)`, `\g<1>`), a conditional group, `\K`, `\G`, `\R`, `\X`, a Unicode property, a control verb or anything else written `(*...)`, a callout, a quantified assertion, or an inline option other than `i`, `m`, `s`, `x`, `xx` and `U` |
| a line in a `.cfg` file | one turning on a check that is off by default and that Debar does not make: `PE` bit `0x80`, which reports `Heuristics.Trojan.Swizzor.Gen` in Windows executables between 64 KiB and 4 MiB whose English menus, dialogs, strings or messages read as random letters, or `OTHER` bit `0x40`, which reports `Heuristics.Worm.Mydoom.M.log`, a potentially unwanted file, in plain data or UTF-16 text that decodes as a log of that worm |
| in a `.cbc` file | not yet: a program that uses a call Debar does not answer yet or an operation it does not support yet; one attached to anything but a trigger or a Windows executable: a PDF, an ELF or Mach-O executable, every file before its kind is known, or the loading of the databases. A program of a format, or that declares calls or engine values, beyond those this Debar knows. Also one whose trigger holds what this table lists for a `.ldb` file. A program proven to do nothing is accepted anywhere |

A scanner without these would call a file clean that they would detect. So a compile that meets one of yours is refused, naming each file, and for a signature program the calls and places not built yet that it needs, and `debar update` leaves the image in use as it was. To go on without them, remove them, or accept the loss with `--skip-unsupported-signatures` for `debar-compiler` or `update.skip-unsupported-signatures = true` for `debar update`.

Every scan result then says so in `signatures_left_out`, whatever its verdict: how many files and lines were left out, and the first three files. The full list is in the account written when the image was compiled, under the same name: the file `debar-compiler --account` names, or `compiled/account.json` in the published generation's folder, under `generations` in `update.directory`.

A signature program of yours that Debar cannot run yet refuses the compile whether `matching.unsigned-programs` is on or off: that setting belongs to a scan, and may be turned on after the image is compiled. With the loss accepted, a scan also names the program, as a `signature-program` not scanned, on each file where it would have run, and such a file is `incomplete`, not `clean`.

A signature the publisher signed never refuses a compile, since you cannot remove it and refusing would stop every later update. If one is ever not supported, or a program it signed needs a call or a place that is not built yet, the update warns, naming it, the database that holds it and what the program needs, and exits 2, as does each later update that finds nothing new, and every scan result counts it. None is today.

## Container signatures for mail

A line of a `.cdb` file whose container is `CL_TYPE_MAIL`, `CL_TYPE_MHTML` or `*` is tested on the attachments of a mail message, and what matches is reported on the message. Each field is tested as follows.

| Field | For an attachment |
| --- | --- |
| container size | the length of the whole message |
| name | its file name, below, decoded, with `_` in place of every byte but an ASCII letter, a digit, `.` and `_`: `invoice (1).exe` is `invoice__1_.exe`. A dash and a space are never in it. Each byte of a letter outside ASCII first loses its highest bit, so `é` in UTF-8 is `C_`; but in a percent-encoded name (`filename*=utf-8''…`) each is `_` |
| compressed size, real size | both the length of the decoded attachment |
| encrypted | always 0 |
| position | always 0, for every attachment |
| CRC-32 | not tested |

The name is the `filename` of the attachment's headers, or else their `name`. Four cases have a fixed name instead, even where a `name` is stated without a `filename`:

- `unknown`: the headers hold a `Content-Disposition`. So an attachment with `Content-Type: application/pdf; name="a.pdf"` and `Content-Disposition: attachment` is `unknown`, not `a.pdf`.
- `mixedtextportion`: HTML or encoded text shown in the message.
- `textportion`: a message attached in an encoding, and the encoded text of a message without attachments.
- `bounce`: a bounced message found in a text.

An attachment that states neither is `attachment`.

A name whose bytes hold 80 in hexadecimal is cut there, since that byte loses its only bit and nothing behind it is read. In UTF-8 this byte is in the Cyrillic `р`, in `À`, in dashes and curved quotation marks, among others: `name="Rechnung – 2024.exe"` is `Rechnung_b`. In `Content-Disposition` such a name also keeps its opening quotation mark, as `_`: `filename="Договор.exe"` is `_P_P_P3P_P2P_Q`. So an expression that starts with `^` or ends with `$` can miss such an attachment. A percent-encoded name is not cut.

The names are held in the memory `memory.container-reading` allows, and only while a loaded signature has a name to test on mail or on web pages. When that memory runs short the names are left out and the attachments still scanned; the result then says that this limit was reached.

Not tested, since the scanner the format was written for does not test them: the content of a message without parts sent as 7bit or without a stated encoding, a uuencoded block, and a message attached without an encoding. What a message attached without an encoding holds is tested as its own attachments: the container size is the length of the attached message, and what matches is reported on it.

The parts of an attached message that Debar scans as extra content are not tested either. That scanner does not test them in most messages, but in one malformed kind of message it does: there a container signature on such a part matches in that scanner and not in Debar. The part itself is still scanned with every other signature.

A line for `CL_TYPE_MAIL` or `CL_TYPE_MHTML` that asks for an encrypted attachment, a position other than 0, or a compressed and a real size that cannot be equal can match nothing. It does not fail the compile, as it does not there: the account counts it under `never_reports` and lists its line.

## Container signatures for web pages

A web page can hold a file inside an address, `<img src="data:application/zip;name=a.zip;base64,…">`. A line of a `.cdb` file whose container is `CL_TYPE_HTML` or `*` is tested on each such file, and one whose container is `CL_TYPE_MAIL` is not, also where the page came in a mail. Each field is tested as for an attachment of mail, above, but for two:

- the container size is the length of the whole page, or of the page attached where it came in a mail;
- the name is the `filename=a.zip` the address states between its type and its data, or else its `name=a.zip`. Without a `filename` it is `textportion` for a text, a picture, a sound, a film and an address without a type, even where that states a `name`. For any other type it is `attachment` when the address states neither.

A page in UTF-16 can be of the type `CL_TYPE_HTML_UTF16` instead. Only a line for that type or for `*` is then tested. A file whose data is not in base64 is not tested, since the scanner the format was written for does not test it; but where the address holds a mail message or a body of several parts written so, its attachments are tested as files of the page.

## A database signed with an expired certificate

The publisher signs its databases, and with each may come a `.sign` file holding the certificates that vouch for the signature, each valid from one date until another. `debar-compiler` and `debar update` refuse a database when any of those certificates, up to the publisher's root, has expired or is not valid yet, and the image in use stays. The message names the file, the certificate, its dates and the time this machine's clock gives:

```
bytecode.cvd: it is signed with a certificate that has expired: that of CN=..., valid from 2025-07-24T16:12:00Z until 2099-01-24T18:45:23Z, while this machine's clock says 2100-01-01T00:00:00Z; if that clock is wrong, set it right and try again; ...
```

**Look at the clock first.** The publisher's certificates of today are valid from 2025-07-24 until 2099, so a machine whose clock is wrong is the likeliest reason.

To use such a database all the same, set `update.allow-expired-database-certificates = true` for `debar update`, or give `debar-compiler` `--allow-expired-database-certificates`. Both then name each such database every time they use it, `debar update` also when it finds nothing new, and the account lists them in `allowed_with_an_expired_certificate`. The exit status stays that of a success. The signature itself must verify either way.

A database that comes without its `.sign` file is held by the older signature in its own header, which has no certificate and so no dates to judge. The same holds beside a `.sign` file of another form, empty or damaged before its first signature, or whose signatures are all for other functionality levels: Debar takes it as left out, without a message. A signature for its own level that Debar should be able to read and cannot, or a `.sign` file longer than 64 KiB, refuses the database, whatever the setting. So does one that holds more than 16 certificates or signers, more than 16 members in any other set, or more than 2,048 values in all; the publisher's hold 3 certificates, one signer and 272 values. If the databases in use hold a `.sign` file that is now refused for one of these reasons, the next `debar update` from a source that offers the same database replaces it, asking each mirror in turn. Until one gives it, updates are refused and the image in use stays; where the source lacks only that database, the refusal names the file: take one from a source that holds that database, such as a folder given with `--from`. Certificates are judged only then, never by a scan or when an image is opened, so an image in use goes on working after its databases' certificates expire.

## A database signed with a certificate used against its limits

A certificate can state limits on its own use: what its key may sign, for which purposes, how many authorities may stand below it, and for which names it may certify. `debar-compiler` and `debar update` refuse a database whose signature rests on a certificate used against one of them, up to and including the publisher's root, and the image in use stays. No setting allows it. The message names the certificate's holder and the limit:

```
CertificateAgainstItsLimit { holder: "CN=...", limit: AuthoritiesBelow { most: 0 } }
```

| Limit | What the certificate states |
| --- | --- |
| `KeyUsageWithoutSigningData`, `KeyUsageWithoutSigningCertificates` | a key usage that leaves out what its key was used for |
| `PurposesWithoutMailProtection` | extended purposes, or a Netscape type, without e-mail protection, the purpose of a signature over a message |
| `NotAnAuthority` | nothing that makes it an authority, though it signed another certificate |
| `AuthoritiesBelow` | a path length shorter than the chain below it |
| `NamesItMayCertify` | a limit on the names it may certify; Debar does not compare names, so it refuses every such authority |
| `UnknownCriticalExtension` | an extension marked critical that Debar does not know |
| `UnreadableOrRepeatedExtension` | one of the limits above in a form that cannot be read, or twice |

The publisher's certificates of today keep every limit they state.

## Switches

A line of a `.cfg` file turns parts of a scan on or off, for every database in the folder. Debar does with each switch what the scanner the format was written for does, wherever it has the thing switched. Which file is read first does not matter: a line that turns off all checks of links (`PHISHING:0x0`) or all signature programs (`BYTECODE:0x0`) turns off those read before it too. One thing does: a list of addresses, a certificate rule or a signature program read while its switch is off stays out, even when a later line turns the switch on again. The publisher's own file holds 21 such lines; none applies at Debar's functionality level, so with the publisher's databases alone every switch stands at its default.

**A switch that changes what Debar finds is never silent.** `debar-compiler` and the `debar update` that publishes print one line for each, such as `own.cfg line 3 turns off archive-rar, so Debar scans less` or `own.cfg line 4 turns off regular-expression-options, so Debar matches differently`, and the account lists them in `switched_off`. A scan names what it left because of one in a `not-scanned` finding with `cause` `database-switch` and the switch in `switch`, so a file with nothing detected is `incomplete`, not `clean`.

| Switches turned off | What a scan does | What the result says |
| --- | --- | --- |
| `archive-rar`, `archive-zip`, `archive-gzip`, `archive-bzip2`, `archive-cab`, `archive-ole2`, `archive-tar`, `archive-cpio`, `archive-seven-zip`, `archive-xz`, `archive-szdd`, `archive-autoit`, `archive-lha`, `archive-binhex`, `archive-sis`, `archive-arj`, `archive-egg`, `archive-alz`, `archive-dmg`, `archive-installshield` (its packages, setup streams and cabinets; files kept behind a program without a mark are still read, as the scanner the format was written for reads them), `document-pdf`, `document-hwp`, `document-rtf`, `document-swf`, `mail-mbox`, `mail-tnef`, `mach-o-parsing` | matches such a file as its own bytes, and opens nothing in it | names the kind of file, such as `rar-archive` |
| `document-html` | matches a page as its own bytes, and makes none of its views; the scanner the format was written for matches nothing of it | names `web-page` |
| `document-script`, `document-javascript-normalisation` | does not match normalised text, or a page's normalised scripts | names `normalised-text` or `web-page-scripts` |
| `other-lzw` | decodes a PDF's streams up to their LZW filter | names `pdf-lzw-streams` |
| `unpack-upx` and the other `unpack-` switches | does not unpack executables of that packer | names the packed image, such as `upx-packed-image` |
| `other-image-fuzzy-hash`, `other-png`, `other-gif`, `other-jpeg`, `other-tiff` | makes no fingerprint of such a picture | names `picture-fingerprint`, when a signature could test it |
| `regular-expression-support`, `executable-icons`, `executable-section-hashes`, `executable-import-hashes`, `phishing-engine`, `executable-certificates`, `executable-catalogs`, all of `BYTECODE` | the signatures that need it cannot detect, and the certificate rules or security catalogues that need it trust nothing | counts them in `signatures_left_out`, with `cause` `database-switch` |
| `other-pdf-name-objects` | does not check a PDF's names | nothing: only the line at the compile |
| `executable-parite-check`, `executable-kriz-check`, `executable-magistr-check`, `executable-polipos-check` | does not look for the marks of that file infector in Windows executables | nothing: only the line at the compile |
| `other-riff` | does not check the headers of animated cursors | nothing: only the line at the compile |

One alert Debar makes by itself has no switch, as in the scanner the format was written for: `Heuristics.BoundsCheck`, for a yC-packed executable whose unpacking would read past the last position a file can have. It is potentially unwanted, and is made whatever the lines above turn off, but for `unpack-yc`, without which such an executable is not unpacked at all.

Four more change how something is matched, not how much: turning off `DOCUMENT` bit `0x10` matches a page's own bytes beside its views, `PHISHING` bit `0x2` leaves named character references as written, `PCRE` bit `0x2` drops the options of regular expressions, and `PCRE` bit `0x4` counts one match of each at most.

A `.sdb` file with a signature that loads acts on pages as turning off `DOCUMENT` bit `0x10` does: every signature in the folder is then matched against a page's own bytes too, comments and capitals included. It also has a page that starts late in a long text matched as normalised text. The account names no switch for it, since no line of a `.cfg` file turned one.

Turning off something Debar does not do changes nothing, and [`not-scanned/`](not-scanned/README.md) lists what that is.

## Security catalogues

A `.cat` file is what Windows calls a security catalogue: a signed list of digests, as comes with drivers and updates. It makes Debar trust what it lists, so **a catalogue can only hide detections, never add one**, and Debar takes it only when a certificate rule of yours trusts its signer. A folder needs a `.crb` file beside it with a rule that trusts the signer, or the authority above it, to sign programs. That rule counts in a `.crb` file of the folder itself, whatever the files are named, and in `daily.cvd` or `daily.cld`. In any other container it does not count for a catalogue, since the scanner the format was written for may read the catalogue before it. A rule that blocks counts wherever it stands.

| A catalogue that verifies makes Debar trust | How |
| --- | --- |
| each Windows executable it lists | by the SHA-1 or SHA-256 a signature of its own would cover, so whether it carries a signature, and whose, changes nothing. It is not scanned |
| each file it lists as a cabinet | by the SHA-1 or SHA-256 of all its bytes, as a line of an `.fp` file is, whatever kind of file it is. No detection in it, or in what it holds, is reported |

What it does **not** make Debar trust:

- **The certificates inside it.** They trust neither an executable signed with one of them nor another catalogue: for that, write a rule. The scanner the format was written for keeps them.
- An executable whose certificate table holds more than its signature or something a signature detects, or whose own signature embeds a certificate one of your rules blocks.
- An installer package, a script or anything else that is no executable or cabinet, and an entry with a digest other than SHA-1 and SHA-256. Such an entry, or a damaged one, ends the reading: what stands before it is trusted, and nothing from there on.
- Anything, with `matching.certificate-trust` off.

A catalogue is verified once, when the databases are compiled, by the same rules as an executable's signature. One that does not verify trusts nothing and refuses no compile. `debar-compiler` and the `debar update` that publishes name it with the reason, and the account lists it in `security_catalogues_not_trusted`:

```
debar: drivers.cat trusts nothing: no certificate rule trusts its signer to sign programs
```

| The reason says | What it means |
| --- | --- |
| it is not a signed security catalogue, or is damaged | another kind of file, one cut short, one with bytes behind it, or one with two signers |
| a certificate inside it cannot be read | |
| a certificate rule blocks a certificate inside it | a rule with trust `0`, in any file of the folder |
| no certificate rule trusts its signer to sign programs | also when a certificate between the signer and the rule's is missing |
| the certificate rule that trusts its signer stands in a container | put that rule into a `.crb` file of the folder itself |
| its signer's certificate has expired or is not valid yet | by the clock of the machine that compiles. A countersignature by a stamper your rules trust, made while the certificate was valid, stands for it, as for an executable; a time stamp of the newer kind (RFC 3161) does not. No setting allows it: `update.allow-expired-database-certificates` is about databases |
| its signature does not hold for what it lists | it was changed after it was signed, or carries a countersignature that does not hold |
| verifying it takes more work than is allowed | raise `update.security-catalogue-steps` |
| a security catalogue inside a container is not read | put the `.cat` file into the folder itself |

What was trusted when the image was compiled stays trusted while the image is in use, though the signer's certificate expires meanwhile; the next compile judges it anew.

## Indicators of compromise

An `.ioc` file is an OpenIOC document, version 1.0 or 1.1. **Debar takes the hashes of files from it and nothing else.** An indicator whose context is `FileItem/Md5sum`, `FileItem/Sha1sum` or `FileItem/Sha256sum`, or whose content has the type `md5`, `sha1` or `sha256`, detects every file with that hash, whatever its size.

- The name reported is the document's file name, a dot and the hash as written, such as `campaign.ioc.44d88612fea8a8f36de82e1278abb02f.UNOFFICIAL`. A space, and each of `\ / ? % * : | " < >`, is an underscore in it.
- The logic of the document is not followed: one hash detects alone, though the document asks for others with it or negates it. Take a hash that marks no malware out of the document.
- File names, registry keys, network addresses and every other kind of indicator are not loaded. The account counts them as `not_loaded`. Most published documents hold no hash at all, and `debar-compiler` names each it read none from, as does the `debar update` that publishes.
- An ignore list does not leave out a hash of an `.ioc` file. A false positive in a `.fp` or `.sfp` file does cancel it.
- A document is read in UTF-8, UTF-16 or UTF-32, told by its first bytes, or in the encoding it declares, under about 1,050 names in any capitals:
  - those whose bytes include those of ASCII: ASCII and its national forms, the ISO 8859, Windows, DOS and Macintosh code pages, KOI8, Shift JIS, EUC, Big5, GBK, GB 18030, Johab, TCVN, T.61 and the like;
  - ISO-2022-JP, -JP-2, -JP-3, -KR, -CN and -CN-EXT, UTF-7, and UTF-7-IMAP, which has no line ends, so only a document on one line is read in it;
  - the EBCDIC code pages, when the document itself is in EBCDIC and begins with its declaration.

  A document in ASCII that declares an EBCDIC code page is damaged from its start, and so is one in EBCDIC that declares an encoding of another kind, unless that is UTF-8 or UTF-16. One that declares a 7-bit set without Latin letters, an EBCDIC code page that begins a declaration with other bytes, such as IBM930, or a name Debar does not know, is refused by name, with or without a byte order mark.
- Entities and attribute defaults the document itself declares count, those in its parameter entities too. Nothing a document refers to is fetched. An entity nobody declared is passed over where the document names an outside definition or uses a parameter entity of its own, unless it says `standalone='yes'`; elsewhere it is damage. So are entities more than 40 deep and parameter entities that add more text than the document is long, or more than 64 KiB to a shorter one. An attribute value above 256 bytes names no hash. These bounds are fixed.

**A damaged document is read up to the damage**, and so is one whose elements stand more than 257 deep, or in which a kind or a context holds an entity from outside the document, or a kind, a context or a hash an `&` that starts no reference. An entity the document names in a hash is no damage: what stands before it is read as the hash, so `HASH&x;` detects, and where that is no hash, none is loaded there. Its hashes before the damage detect, and the compile is not refused, since the scanner the format was written for loads it too. `debar-compiler`, and the `debar update` that publishes, print a line such as `indicators: own.ioc line 40: the document ends within an element; what follows is not read`, the account lists it in `damaged`, and every scan result counts the lines not read in `signatures_left_out`, with `cause` `damaged`.

## Lines that load but never detect

The scanner the format was written for loads some signatures it then never reports. Debar does the same, so a set that works there keeps working here: a signature with a name that is not UTF-8 text, for an unknown target, with an attribute Debar's functionality level does not know, or outside that level, a basic signature whose body starts with an equals sign, a container signature for mail that no attachment can match, an archive entry signature with an encryption flag above 2, or a hash in an `.ioc` file that a comment or a CDATA section parts from its tag. Debar also never reports an archive entry signature with a size above 2147483647. A flag or a size is read by its low 32 bits. The account counts each (`never_reports`, `target_not_loaded`, `not_loaded`, `outside_functionality_level`), and `lines_not_compiled` lists the lines of a file that never report. A hash of the import table of a 64-bit program never detects either, since only 32-bit programs are hashed; nothing counts it, for a hash does not say which kind it is of. A malformed line fails the compile, naming its file and line, as it does there.

## What a folder may hold

Give a folder that holds the database files themselves, and nothing else but other files. A symbolic link, a subfolder or a socket is refused by name, by `debar-compiler` and `debar update` alike: a link's target lies outside the folder whose owner and permissions are checked, and signatures in a subfolder would be left out without a word. A container platform that mounts configuration as links, as Kubernetes does for a ConfigMap, needs the files copied into a plain folder first.

In a container that maps users, `debar update` run as 65534 (`nobody`) takes every such user's update folder and credentials file for its own: run it as a user with a number of its own ([why](serverless.md#which-user-debar-runs-as)).

A database is read by the extension its name ends with. A name that holds one of those extensions elsewhere, such as `own.ndb.txt`, `own.ndb.gz`, `own.ndb.bak` or `own.ndb` followed by a space, is refused by name: it is almost surely a database that would go unread, and its signatures would never detect. To put a database out of use, move it out of the folder. Any other file, such as a `README.txt` or one with no extension, is left unread, and both `debar-compiler` and the `debar update` that publishes name it.

## A source that lacks one of the publisher's databases

`debar update` publishes an image only from every database the publisher makes: `main`, `daily` and `bytecode`. When the folder `--from` names, or the mirror, does not hold one and the generation in use does not either, the update is refused, naming each missing database, and exits 1; the image in use, if there is one, stays. The files only that database detects would otherwise scan clean. Look first at whether the publisher's mirroring tool finished filling the folder. Among several mirrors, one that lacks a database is passed over for the next, with a warning.

To do without a database on purpose, leave it out of the folder or mirror and name it:

```toml
[update]
optional-databases = "bytecode"
```

Several names are separated by commas. Any other name than those three, written so, refuses the settings, as does `none` beside a name. A database named there is still taken from the folder or mirror used if that offers it, but no further mirror is asked for it, and one the generation in use holds is kept, whether the source is a folder or a mirror, unless its `.sign` file can no longer be read or is over the bounds above. A held database that is not named may be absent from a folder, but a mirror that does not serve it is refused.

**Doing without `daily` needs `update.max-age` too.** The publisher signs `daily` every day or so and leaves `main` and `bytecode` as they are for months, so without `daily` every signed time in the set is older than the 3 days `update.max-age` allows, and the update is refused as too old. Set it to an age you accept, in minutes, such as `129600min` for 90 days, or to `unbounded`.

**To be rid of a database the generation in use holds,** name it, take it out of the source, and start from an empty `update.directory`:

1. Empty `update.directory`, but for the `proxy-credentials` file if you have one there, or name a new folder. Without its generations Debar no longer accounts for the image at `image.path`, so the next `debar update` refuses to publish over it.
2. Run `debar update --replace-unaccounted-image` once. It publishes the smaller image over that one. The versions held before are gone with the old folder, so only this release's own floors and `update.minimum-versions` keep the source from offering an older database this once.
3. Restart every running scanner. One that holds the larger image refuses the smaller one, naming the missing database, and goes on scanning with the image it has until it is restarted.

`debar update` always takes at least one of the publisher's databases. A file the publisher signed does not count as one of them when it lies in `update.own-databases`: put it in the folder or on the mirror the update takes from. For signatures of your own alone, use `debar-compiler --databases`, which asks for none.

## Own databases that are gone

The folder `update.own-databases` names must hold at least one database. When it is empty, or holds only files that are no database, such as notes, `debar update` is refused, naming the folder, and exits 1; the image in use stays. The files only your own signatures detect would otherwise scan clean because a volume was not mounted. When you have no databases of your own, leave the setting out.

When only some of them are gone, the update warns, naming every database the generation in use held and the new one does not, publishes without them, and exits 2. It warns before the new image is in place, so an update killed before it could warn leaves the image it found. When the image was removed from `image.path`, or is replaced with `--replace-unaccounted-image`, the newest published generation in `update.directory` is compared with instead; if its copy of your databases cannot be read, the update says so, publishes and exits 2. An `update.directory` started anew holds nothing to compare with and brings no warning. Leaving the setting out is told in the same way. It is told once: the next update compares with the image just published. If you did not take the file out, put it back and run `debar update` again. A renamed file is named too, so keep a file's name when you change what it holds. A file that keeps its name but holds fewer signatures than before, or none, is taken without a warning. An update that publishes nothing, because it was refused or every mirror asked to be retried later, leaves the image in use with the databases it has.

## A folder with no signature

A folder that is empty, or in which nothing detects, is refused, naming the folder and what it holds: every file would otherwise scan clean, and a wrong path or a failed copy would look like a healthy scanner. An image that holds no signature is refused in the same way when a scan opens it.

Nothing detects in a folder of comments, false positives, ignore lists, allowed URLs, file types or switches, of signatures for an unknown target or outside the functionality level, of hashes that a false positive of the same hash cancels, or of signature programs proven to report nothing. A folder whose every signature waits for a setting that is off by default, `matching.potentially-unwanted` or `matching.unsigned-programs`, compiles, and `debar-compiler` names the setting.

Debar does not recognise a logical signature whose conditions can never hold together, or one that waits for a byte comparison that can never match, so a folder of nothing else compiles, and nothing says that it detects nothing.

## An image an older Debar compiled

A scan refuses an image of another layout version and says to run `debar update`, or `debar-compiler` on a folder of your own. The update compiles the databases again, under the rules above, so a folder an older version compiled without a word may now be refused.

## File types of your own

Debar recognises the kinds of file its databases list. With no `.ftm` file, or only ones that list patterns or partition magics, it also uses the signature format's default types, so a folder of nothing but your own signatures opens archives, documents and executables.

**A `.ftm` file that lists any file magic (a line starting `0:`) replaces the default types.** If it lists only ZIP, only ZIP files are recognised by their first bytes: a gzip file or a PDF is matched as plain bytes, nothing inside it is opened, and the result does not say so. The scanner the format was written for does the same. The publisher's `daily` database lists every kind, so this matters only to a folder without it: there, list every kind you want opened, or list none.
