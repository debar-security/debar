# Signature databases of your own

Debar reads the databases of the signature format `README.md` names. A folder of your own signatures is compiled by `debar-compiler --databases`, or beside the publisher's by `debar update` from the folder `update.own-databases` names. This page says which kinds of file Debar supports, what happens with the others, and what a file-type database of your own changes.

## Supported

| Files | What they hold |
| --- | --- |
| `.cvd`, `.cld`, `.cud` | containers holding the files below |
| `.hdb`, `.hsb`, `.hdu`, `.hsu` | hashes of whole files |
| `.mdb`, `.msb`, `.mdu`, `.msu` | hashes of the sections of executables |
| `.ndb`, `.ndu` | extended signatures |
| `.db` | basic signatures: a name, `=` and a body, looked for anywhere in anything |
| `.sdb` | extended signatures, which also change how every web page is matched, below |
| `.ldb`, `.ldu` | logical signatures, but for what the next section lists |
| `.cdb` | signatures on the entries of archives and other containers, and on the attachments of mail, [below](#container-signatures-for-mail) |
| `.zmd`, `.rmd` | archive entry signatures: on the entries of a ZIP, or of a RAR, by name, sizes, encryption, CRC-32 and position |
| `.cbc` | signature programs; one you supply runs only with `matching.unsigned-programs` on |
| `.crb`, `.idb` | certificate rules; icons that logical signatures name |
| `.fp`, `.sfp`, `.ign`, `.ign2` | false positives, signatures to leave out |
| `.pdb`, `.gdb`, `.wdb` | monitored and allowed addresses, which the links in mail are checked against |
| `.cfg`, `.ftm` | switches, below; file types |

## Not supported

| Files or signatures | What they hold |
| --- | --- |
| `.yar`, `.yara` | YARA rules; a file holding only comments leaves nothing out |
| `.imp` | hashes of import tables |
| `.ioc` | indicators of compromise |
| `.pwdb` | passwords to try on archives |
| `.cat` | security catalogues |
| in a `.ldb` or `.ldu` file | a macro subsignature; a word, line or alphanumeric boundary at the inner edge of a part; a regular expression with a recursion or subroutine call, a conditional group, `\K`, `\G`, `\R`, a Unicode property, a control verb, a callout, a quantified assertion or an option Debar does not run |
| a line in a `.cfg` file | one turning on a check that is off by default and that Debar does not make: `PE` bit `0x80` or `OTHER` bit `0x40` |
| in a `.ndb` or `.ndu` file | a word, line or alphanumeric boundary at the inner edge of a part |

A scanner without these would call a file clean that they would detect. So a compile that meets one of yours is refused, naming each file, and `debar update` leaves the image in use as it was. To go on without them, remove them, or accept the loss with `--skip-unsupported-signatures` for `debar-compiler` or `update.skip-unsupported-signatures = true` for `debar update`.

Every scan result then says so in `signatures_left_out`, whatever its verdict: how many files and lines were left out, and the first three files. The full list is in the account written when the image was compiled, under the same name: the file `debar-compiler --account` names, or `compiled/account.json` in the published generation's folder, under `generations` in `update.directory`.

A signature the publisher signed never refuses a compile, since you cannot remove it and refusing would stop every later update. If one is ever not supported, the update warns, naming it, and exits 2, as does each later update that finds nothing new, and every scan result counts it. None is today.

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

The names are held in the memory `memory.container-reading` allows, and only while a loaded signature has a name to test on mail. When that memory runs short the names are left out and the attachments still scanned; the result then says that this limit was reached.

Not tested, since the scanner the format was written for does not test them: the content of a message without parts sent as 7bit or without a stated encoding, a uuencoded block, and a message attached without an encoding. What a message attached without an encoding holds is tested as its own attachments: the container size is the length of the attached message, and what matches is reported on it.

The parts of an attached message that Debar scans as extra content are not tested either. That scanner does not test them in most messages, but in one malformed kind of message it does: there a container signature on such a part matches in that scanner and not in Debar. The part itself is still scanned with every other signature.

A line for `CL_TYPE_MAIL` or `CL_TYPE_MHTML` that asks for an encrypted attachment, a position other than 0, or a compressed and a real size that cannot be equal can match nothing. It does not fail the compile, as it does not there: the account counts it under `never_reports` and lists its line.

## A database signed with an expired certificate

The publisher signs its databases, and with each may come a `.sign` file holding the certificates that vouch for the signature, each valid from one date until another. `debar-compiler` and `debar update` refuse a database when any of those certificates, up to the publisher's root, has expired or is not valid yet, and the image in use stays. The message names the file, the certificate, its dates and the time this machine's clock gives:

```
bytecode.cvd: it is signed with a certificate that has expired: that of CN=..., valid from 2025-07-24T16:12:00Z until 2099-01-24T18:45:23Z, while this machine's clock says 2100-01-01T00:00:00Z; if that clock is wrong, set it right and try again; ...
```

**Look at the clock first.** The publisher's certificates of today are valid from 2025-07-24 until 2099, so a machine whose clock is wrong is the likeliest reason.

To use such a database all the same, set `update.allow-expired-database-certificates = true` for `debar update`, or give `debar-compiler` `--allow-expired-database-certificates`. Both then name each such database every time they use it, `debar update` also when it finds nothing new, and the account lists them in `allowed_with_an_expired_certificate`. The exit status stays that of a success. The signature itself must verify either way.

A database that comes without its `.sign` file is held by the older signature in its own header, which has no certificate and so no dates to judge. The same holds beside a `.sign` file of another form, empty or damaged before its first signature, or whose signatures are all for other functionality levels: Debar takes it as left out, without a message. A signature for its own level that Debar should be able to read and cannot, or a `.sign` file longer than 64 KiB, refuses the database, whatever the setting. Certificates are judged only then, never by a scan or when an image is opened, so an image in use goes on working after its databases' certificates expire.

## Switches

A line of a `.cfg` file turns parts of a scan on or off, for every database in the folder. Debar does with each switch what the scanner the format was written for does, wherever it has the thing switched. The publisher's own file holds 21 such lines; none applies at Debar's functionality level, so with the publisher's databases alone every switch stands at its default.

**A switch that changes what Debar finds is never silent.** `debar-compiler` and the `debar update` that publishes print one line for each, such as `own.cfg line 3 turns off archive-rar, so Debar scans less` or `own.cfg line 4 turns off regular-expression-options, so Debar matches differently`, and the account lists them in `switched_off`. A scan names what it left because of one in a `not-scanned` finding with `cause` `database-switch` and the switch in `switch`, so a file with nothing detected is `incomplete`, not `clean`.

| Switches turned off | What a scan does | What the result says |
| --- | --- | --- |
| `archive-rar`, `archive-zip`, `archive-gzip`, `archive-bzip2`, `archive-cab`, `archive-ole2`, `archive-tar`, `archive-cpio`, `archive-seven-zip`, `archive-xz`, `archive-szdd`, `archive-autoit`, `archive-lha`, `archive-binhex`, `archive-sis`, `archive-arj`, `archive-egg`, `archive-alz`, `archive-dmg`, `archive-installshield` (its packages, setup streams and cabinets; files kept behind a program without a mark are still read, as the scanner the format was written for reads them), `document-pdf`, `document-hwp`, `document-rtf`, `document-swf`, `mail-mbox`, `mail-tnef`, `mach-o-parsing` | matches such a file as its own bytes, and opens nothing in it | names the kind of file, such as `rar-archive` |
| `document-html` | matches a page as its own bytes, and makes none of its views; the scanner the format was written for matches nothing of it | names `web-page` |
| `document-script`, `document-javascript-normalisation` | does not match normalised text, or a page's normalised scripts | names `normalised-text` or `web-page-scripts` |
| `other-lzw` | decodes a PDF's streams up to their LZW filter | names `pdf-lzw-streams` |
| `unpack-upx` and the other `unpack-` switches | does not unpack executables of that packer | names the packed image, such as `upx-packed-image` |
| `other-image-fuzzy-hash`, `other-png`, `other-gif`, `other-jpeg`, `other-tiff` | makes no fingerprint of such a picture | names `picture-fingerprint`, when a signature could test it |
| `regular-expression-support`, `executable-icons`, `executable-section-hashes`, `phishing-engine`, `executable-certificates`, all of `BYTECODE` | the signatures that need it cannot detect | counts them in `signatures_left_out`, with `cause` `database-switch` |
| `other-pdf-name-objects` | does not check a PDF's names | nothing: only the line at the compile |

Four more change how something is matched, not how much: turning off `DOCUMENT` bit `0x10` matches a page's own bytes beside its views, `PHISHING` bit `0x2` leaves named character references as written, `PCRE` bit `0x2` drops the options of regular expressions, and `PCRE` bit `0x4` counts one match of each at most.

A `.sdb` file with a signature that loads acts on pages as turning off `DOCUMENT` bit `0x10` does: every signature in the folder is then matched against a page's own bytes too, comments and capitals included. It also has a page that starts late in a long text matched as normalised text. The account names no switch for it, since no line of a `.cfg` file turned one.

Turning off something Debar does not do changes nothing, and [`not-scanned/`](not-scanned/README.md) lists what that is.

## Lines that load but never detect

The scanner the format was written for loads some signatures it then never reports. Debar does the same, so a set that works there keeps working here: a signature with a name that is not UTF-8 text, for an unknown target, with an attribute Debar's functionality level does not know, or outside that level, a basic signature whose body starts with an equals sign, a container signature for mail that no attachment can match, or an archive entry signature with an encryption flag above 2. Debar also never reports an archive entry signature with a size above 2147483647. A flag or a size is read by its low 32 bits. The account counts each (`never_reports`, `target_not_loaded`, `not_loaded`, `outside_functionality_level`), and `lines_not_compiled` lists the lines of a file that never report. A malformed line fails the compile, naming its file and line, as it does there.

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

Several names are separated by commas. Any other name than those three, written so, refuses the settings, as does `none` beside a name. A database named there is still taken from the folder or mirror used if that offers it, but no further mirror is asked for it, and one the generation in use holds is kept, whether the source is a folder or a mirror. A held database that is not named may be absent from a folder, but a mirror that does not serve it is refused.

**Doing without `daily` needs `update.max-age` too.** The publisher signs `daily` every day or so and leaves `main` and `bytecode` as they are for months, so without `daily` every signed time in the set is older than the 3 days `update.max-age` allows, and the update is refused as too old. Set it to an age you accept, in minutes, such as `129600min` for 90 days, or to `unbounded`.

**To be rid of a database the generation in use holds,** name it, take it out of the source, and start from an empty `update.directory`:

1. Empty `update.directory`, but for the `proxy-credentials` file if you have one there, or name a new folder. Without its generations Debar no longer accounts for the image at `image.path`, so the next `debar update` refuses to publish over it.
2. Run `debar update --replace-unaccounted-image` once. It publishes the smaller image over that one. The versions held before are gone with the old folder, so only this release's own floors and `update.minimum-versions` keep the source from offering an older database this once.
3. Restart every running scanner. One that holds the larger image refuses the smaller one, naming the missing database, and goes on scanning with the image it has until it is restarted.

`debar update` always takes at least one of the publisher's databases. A file the publisher signed does not count as one of them when it lies in `update.own-databases`: put it in the folder or on the mirror the update takes from. For signatures of your own alone, use `debar-compiler --databases`, which asks for none.

## A folder with no signature

A folder that is empty, or in which nothing detects, is refused, naming the folder and what it holds: every file would otherwise scan clean, and a wrong path or a failed copy would look like a healthy scanner. An image that holds no signature is refused in the same way when a scan opens it.

Nothing detects in a folder of comments, false positives, ignore lists, allowed URLs, file types or switches, of signatures for an unknown target or outside the functionality level, of hashes that a false positive of the same hash cancels, or of signature programs proven to report nothing. A folder whose every signature waits for a setting that is off by default, `matching.potentially-unwanted` or `matching.unsigned-programs`, compiles, and `debar-compiler` names the setting.

Debar does not recognise a logical signature whose conditions can never hold together, or one that waits for a byte comparison that can never match, so a folder of nothing else compiles, and nothing says that it detects nothing.

## An image an older Debar compiled

A scan refuses an image of another layout version and says to run `debar update`, or `debar-compiler` on a folder of your own. The update compiles the databases again, under the rules above, so a folder an older version compiled without a word may now be refused.

## File types of your own

Debar recognises the kinds of file its databases list. With no `.ftm` file, or only ones that list patterns or partition magics, it also uses the signature format's default types, so a folder of nothing but your own signatures opens archives, documents and executables.

**A `.ftm` file that lists any file magic (a line starting `0:`) replaces the default types.** If it lists only ZIP, only ZIP files are recognised by their first bytes: a gzip file or a PDF is matched as plain bytes, nothing inside it is opened, and the result does not say so. The scanner the format was written for does the same. The publisher's `daily` database lists every kind, so this matters only to a folder without it: there, list every kind you want opened, or list none.
