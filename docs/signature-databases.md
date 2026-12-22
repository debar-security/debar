# Signature databases of your own

Debar reads the databases of the signature format `README.md` names. A folder of your own signatures is compiled by `debar-compiler --databases`, or beside the publisher's by `debar update` from the folder `update.own-databases` names. This page says which kinds of file Debar supports, what happens with the others, and what a file-type database of your own changes.

## Supported

| Files | What they hold |
| --- | --- |
| `.cvd`, `.cld`, `.cud` | containers holding the files below |
| `.hdb`, `.hsb`, `.hdu`, `.hsu` | hashes of whole files |
| `.mdb`, `.msb`, `.mdu`, `.msu` | hashes of the sections of executables |
| `.ndb`, `.ndu` | extended signatures |
| `.ldb`, `.ldu` | logical signatures, but for what the next section lists |
| `.cdb` | signatures on the entries of archives and other containers |
| `.cbc` | signature programs; one you supply runs only with `matching.unsigned-programs` on |
| `.crb`, `.idb` | certificate rules; icons that logical signatures name |
| `.fp`, `.sfp`, `.ign`, `.ign2`, `.wdb` | false positives, signatures to leave out, allowed URLs |
| `.cfg`, `.ftm` | engine switches; file types |

## Not supported

| Files or signatures | What they hold |
| --- | --- |
| `.yar`, `.yara` | YARA rules |
| `.pdb`, `.gdb` | lists of monitored URLs: Debar has no phishing check yet, so nothing matches them |
| `.sdb`, `.db` | script signatures; signatures of the oldest form |
| `.imp` | hashes of import tables |
| `.ioc` | indicators of compromise |
| `.pwdb` | passwords to try on archives |
| `.cat` | security catalogues |
| `.rmd`, `.zmd` | archive entry signatures of the oldest form |
| in a `.ldb` or `.ldu` file | a macro subsignature; a word, line or alphanumeric boundary at the inner edge of a part; a regular expression with a recursion or subroutine call, a conditional group, `\K`, `\G`, `\R`, a Unicode property, a control verb, a callout, a quantified assertion or an option Debar does not run |
| in a `.ndb` or `.ndu` file | a word, line or alphanumeric boundary at the inner edge of a part |

A scanner without these would call a file clean that they would detect. So a compile that meets one of yours is refused, naming each file, and `debar update` leaves the image in use as it was. To go on without them, remove them, or accept the loss with `--skip-unsupported-signatures` for `debar-compiler` or `update.skip-unsupported-signatures = true` for `debar update`. Every scan result then names the files in `signatures_left_out`, whatever its verdict.

A signature the publisher signed never refuses a compile, since you cannot remove it and refusing would stop every later update. If one is ever not supported, the update warns and exits 2, and every scan result names it. None is today, except that the publisher's own lists of monitored URLs are not matched either.

## Lines that load but never detect

The scanner the format was written for loads some signatures it then never reports. Debar does the same, so a set that works there keeps working here: a signature with a name that is not UTF-8 text, for an unknown target, with an attribute Debar's functionality level does not know, or outside that level. The account counts each (`never_reports`, `target_not_loaded`, `not_loaded`, `outside_functionality_level`). A malformed line fails the compile, naming its file and line, as it does there.

## A folder with no signature

A folder that is empty, or in which nothing detects, is refused, naming the folder and what it holds: every file would otherwise scan clean, and a wrong path or a failed copy would look like a healthy scanner. An image that holds no signature is refused in the same way when a scan opens it.

## File types of your own

Debar recognises the kinds of file its databases list. With no `.ftm` file, or only ones that list patterns or partition magics, it also uses the signature format's default types, so a folder of nothing but your own signatures opens archives, documents and executables.

**A `.ftm` file that lists any file magic (a line starting `0:`) replaces the default types.** If it lists only ZIP, only ZIP files are recognised by their first bytes: a gzip file or a PDF is matched as plain bytes, nothing inside it is opened, and the result does not say so. The scanner the format was written for does the same. The publisher's `daily` database lists every kind, so this matters only to a folder without it: there, list every kind you want opened, or list none.
