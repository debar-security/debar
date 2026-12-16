# Beyond the reference scanner

Debar loads the signature databases of each supported signature format unchanged (`PRODUCT.md`). Debar's aim is to make every detection the reference scanner makes (Constitution §1); where one of Debar's own bounds stops a scan short, it can miss one, and the file is then reported as not wholly scanned, never clean. The reference scanner's detections are a floor, not a ceiling: where it misses something because of a defect or a limit set for its own design, Debar may report more. A detection beyond the reference scanner's is never a false positive.

This page lists every case where Debar, as it is now, reports more than the reference scanner at its pinned version for the same file, databases and settings: a detection the reference scanner does not make, or a file reported as not wholly scanned where the reference scanner reports it clean. A change that adds or removes such a case updates this page in the same pull request.

Each case is one `##` section with the same fields, in this order:

- **Debar reports**: what Debar reports, and through which interface.
- **The reference scanner reports**: what it prints for the file at default settings.
- **Settings that matter**: the options or settings the difference depends on.
- **Proved by**: the requirement in `specs/` that proves Debar's side, or the test where no requirement covers it yet.
- **Never a false positive because**: why what Debar adds is something the reference scanner itself reports or would report, or what proof is still owed.

## A file a limit left partly unscanned is reported as not wholly scanned

- **Debar reports**: in native mode, a scan that detected nothing and was stopped by a limit has the verdict `NotWhollyScanned`, naming each limit reached. A scan that failed in Debar itself gets the same verdict; damaged content is not such a failure.
- **The reference scanner reports**: `OK`, with exit status 0. With `--alert-exceeds-max` (`AlertExceedsMax`) it reports `Heuristics.Limits.Exceeded.<Name> FOUND` for some limits, the first one reached only. For other limits it reports `OK` even with that option. Those include a PE section over 1 GiB, the mail parsing limits and the VBA module size.
- **Settings that matter**: native mode only. Without `--alert-exceeds-max`, compatibility mode and the comparison report (`debar comparison-report`) report nothing found, as the reference scanner does; with it, an RTF document can also raise the scan-size alert described in "An RTF object refused while outer objects hold the scan room alerts its limit", below. The verdict can come from any limit: file size, scan size, depth, file count, scan time, `limits.vba-module-size`, the `limits.email-*` limits or the largest hashed section. It can also come from Debar's own bounds: `limits.section-hash-bytes-per-object-byte`, the decoded script size, `memory.produced-bytes`, `limits.regular-expression-stack`, `limits.regular-expression-instructions-per-step` and `limits.rtf-object-data-depth`, and an embedded RTF object whose bytes did not all fit the room left to scan, which names `scan-size`. It also comes from content Debar does not decode yet: a cabinet file of a Quantum folder names `undecoded-compression` (`specs/cabinet-archives.lazyspec.md`, "A CAB File Compressed With Quantum Is Tested And Reported As Not Wholly Scanned"). So does a UPX-packed executable left packed: a decompressor named over data that decodes as none of the streams names `damaged-structure`, one past `memory.decoder` names `decoder`, and one whose databases switch UPX unpacking off names `upx-packed-image` (`specs/packed-executables.lazyspec.md`). So does a Upack-packed executable left packed: one whose entry code, tables or data do not unpack, and that UPX does not unpack either, names `damaged-structure`, one past what remains of `memory.decoder` names `decoder`, and a three-section one whose databases switch Upack unpacking off names `upack-packed-image` (`specs/upack-packed-executables.lazyspec.md`). So does an MSZIP cabinet folder whose 32 KiB history does not fit what the decoders already holding `memory.decoder` have left of it: its files are not scanned and name `decoder` (`specs/cabinet-archives.lazyspec.md`, "The MSZIP Histories Of A CAB's Folders Are Held Together Within memory.decoder"). An LZX folder is not refused there: one whose history does not fit between its files is decoded again from its start. So does a RAR 5 compressed file whose window, at least 256 KiB and at most 1 GiB, does not fit what remains of `memory.decoder`, and the solid files after it up to the next compressed file that is not solid: they are not scanned and name `decoder`, while a stored file between them is scanned and does not end that run (`specs/rar-archives.lazyspec.md`, "A RAR 5 Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own"). So does a RAR 2.9 to 4.x file whose PPMd model, 1 MiB to 256 MiB as its block declares, does not fit what remains of `memory.decoder`, with each later file that continues that model and the solid files after them: they are scanned only as far as they decoded and name `decoder` (`specs/rar-archives.lazyspec.md`, "A RAR 2.9 To 4.x Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own"; `docs/not-scanned.md`). The native data of an OLE1 object in an RTF document whose class is neither `Package` nor a compound file names `not-built` (`specs/rtf-documents.lazyspec.md`, "An RTF Document's Embedded Objects Are Scanned As Objects Of Their Own"; `docs/not-scanned.md`). A RAR archive's alternate data streams and other service data name `alternate-data-stream` or `service-data` (`specs/rar-archives.lazyspec.md`, "A RAR's Alternate Data Streams And Other Service Data Are Named And Not Scanned"), and a RAR file header before the archive's main header names `damaged-structure`. So does an object whose format module reports its structure damaged where Debar reads it, whether its reading stops at the damage or goes on past it: it names `damaged-structure`. Damage a module handles on its own without reporting it, such as a damaged VBA `dir` stream or a ZIP member cut short or failing to inflate ([#95](https://github.com/debar-security/debar/issues/95)), does not yet name it (`specs/scan-results.lazyspec.md`, "A File Whose Structure Is Damaged Where Debar Reads It Is Incomplete, Naming Damaged Structure"; `docs/not-scanned.md`, "Content past damage Debar cannot read through"). A regular expression that passes `limits.regular-expression-steps` or `limits.regular-expression-choices` gives this verdict too, where the reference scanner reports `OK` even with `--alert-exceeds-max`. Those own bounds can also lose a detection the reference scanner makes; there this verdict makes the loss visible rather than adding anything.
- **Proved by**: `specs/scan-limits.lazyspec.md`, "A Scan That Leaves Content Unscanned Is Never Reported As Nothing Found".
- **Never a false positive because**: it is not a detection. No signature name is reported and the verdict is not a threat class; it names the limits that left content unscanned.

## A UPX-packed executable whose code names the wrong decoder is still unpacked

- **Debar reports**: the unpacked image as an object one level below the executable, and any detection in it. This covers a 32-bit UPX-packed executable whose packed data is an NRV stream, where the code at its entry point names a different NRV decoder and loads the data from a place in its section other than its start or where UPX's own builds put it.
- **The reference scanner reports**: the packed bytes alone, with no unpacked object.
- **Settings that matter**: none.
- **Proved by**: `specs/packed-executables.lazyspec.md`, "A UPX-Packed Windows Executable's Unpacked Image Is Scanned As One Object".
- **Never a false positive because**: the image is the one the reference scanner itself unpacks from the same packed data when the entry point names the decoder that matches. Only the decoder's name in the entry code differs, and the image is rebuilt exactly as the reference rebuilds it.

## A file holding content Debar does not unpack or decode is reported as not wholly scanned

- **Debar reports**: in native mode, a file with nothing detected that holds content Debar recognises but does not open has the verdict `NotWhollyScanned`. `debar scan` reports it `incomplete`, with a `not-scanned` finding giving `what` (such as `arj-archive`, `encrypted-archive-member` or `encrypted-document`) and `cause` (`not-built` or `encrypted`). That content is: the archive, image, installer and document types listed in the requirement below, UTF-16 web pages, uuencoded files, encoded scripts and CryptFF files, encrypted ZIP members, 7z folders, OLE2 documents and PDFs, ZIP members compressed by a method Debar does not read, Excel 4 macro sheets, an RTF document's content outside its object data, such as a picture (`rtf-content-outside-object-data`), images in a web page's style (`web-page-style-data-uri`), and content whose module the databases switch off: an RTF document (`rtf-document`), a UPX-packed image (`upx-packed-image`), a Upack-packed image (`upack-packed-image`), a compressed Flash file (`compressed-flash-file`) and a Mach-O universal binary (`mach-o-universal-binary`), each with cause `not-built`. It counts whether that content is the file itself or is found inside it. A picture a loaded picture fingerprint signature could test and that gets no fingerprint is named the same way, as `what` `fact`, `fact` `picture-fingerprint`, with `cause` `damage`, `unsupported` or `not-built` (`specs/picture-fingerprints.lazyspec.md`, "A Picture Debar Does Not Fingerprint Leaves Its File Not Wholly Scanned"); one refused by `memory.picture` names that setting among the limits reached, and one left unfingerprinted because `matching.picture-hashes` is off has `cause` `setting` and `setting` `matching.picture-hashes`.
- **The reference scanner reports**: `OK` for such a file when nothing is detected.
- **Settings that matter**: native mode only. Compatibility mode and the comparison report (`debar comparison-report`) report nothing found, as the reference scanner does. A raw-only scan records none of this, as its scope is the file's own bytes.
- **Proved by**: `specs/scan-results.lazyspec.md`, "A File Holding Content Debar Does Not Unpack Or Decode Is Incomplete, Naming That Content".
- **Never a false positive because**: it is not a detection. No signature name is reported; the finding names content a signature could have been written against and Debar did not match. A record disappears when Debar gains the format module that opens that kind of content.

## A signature program switched off is reported as not wholly scanned

- **Debar reports**: in native mode, with `matching.programs` off, a file with nothing detected on which a program would have run or been named as not built is `incomplete`, with a `not-scanned` finding giving `what` `signature-program`, the program, `cause` `setting` and `setting` `matching.programs`. With `matching.unsigned-programs` off, a program from a database file outside its publisher's signed containers is named the same way, naming `matching.unsigned-programs`. A file the databases trust by a false-positive hash stays `clean`.
- **The reference scanner reports**: `OK` for such a file when nothing else is detected, its signature programs being off.
- **Settings that matter**: native mode only: `matching.programs` off (it is on by default), or `matching.unsigned-programs` off (its default) with a program loaded from outside its publisher's signed containers. Compatibility mode and the comparison report (`debar comparison-report`) report nothing found, as the reference scanner does.
- **Proved by**: `specs/signature-programs.lazyspec.md`, "matching.programs Off Runs No Signature Program And Names Each One It Skips" and "A Signature Program From An Unsigned Database File Runs Only With matching.unsigned-programs".
- **Never a false positive because**: it is not a detection. No signature name is reported; the finding names a loaded signature the operator's setting kept from running.

## An RTF object refused while outer objects hold the scan room alerts its limit

- **Debar reports**: in compatibility mode with `--alert-exceeds-max`, near `--max-scan-size`, `Heuristics.Limits.Exceeded.MaxScanSize` for an RTF document when an embedded object is refused because the bytes of objects waiting in its outer groups hold the room left to scan. Debar keeps those bytes in the room so that the objects scanned meanwhile cannot spend it (`specs/rtf-documents.lazyspec.md`, "RTF Objects Waiting In Outer Groups Share The Room Left To Scan").
- **The reference scanner reports**: not yet recorded for this case.
- **Settings that matter**: `--max-scan-size` (`MaxScanSize`) and `--alert-exceeds-max` (`AlertExceedsMax`). Without `--alert-exceeds-max` the refusal names `scan-size` and adds no detection.
- **Proved by**: `specs/rtf-documents.lazyspec.md`, "RTF Objects Waiting In Outer Groups Share The Room Left To Scan", which proves the refusal and the named `scan-size` but runs without `--alert-exceeds-max`.
- **Never a false positive because**: proof is owed. A comparison case with `--alert-exceeds-max` near `--max-scan-size` has to record what the reference scanner reports for the same file. The alert is a limit notice, not a signature's detection.

## A UPX-packed executable of the LZMA method as UPX 3.94 and later write it is unpacked

- **Debar reports**: the unpacked image as an object one level below the executable, and any detection in it. This covers a 32-bit executable packed with `--lzma` by UPX 3.94 or later, whose LZMA decompressor at its entry point differs from the forms earlier UPX releases write.
- **The reference scanner reports**: the packed bytes alone, with no unpacked object.
- **Settings that matter**: UPX unpacking switched on. With the switch line turning it off, neither unpacks the executable; Debar names no limit and records the packed image as `upx-packed-image`, not scanned. Separately, an executable the size limits or `memory.decoder` refuse is not unpacked by Debar, which names that limit.
- **Proved by**: `specs/packed-executables.lazyspec.md`, "A UPX-Packed Windows Executable Unpacks To The Bytes The Reference Scanner Scans", whose test expects the image the reference scanner unpacks from the same compressed data under the decompressor form it recognises; and the comparison harness's fixture `fixtures/upx/upx-4.2.4-lzma.exe`, UPX 4.2.4's own `--lzma` packing. The same packed data, with its decompressor patched to the form the reference recognises, unpacks in the reference to an image byte-identical to Debar's.
- **Never a false positive because**: the unpacked image is the program UPX packed, decoded from the same compressed data into the same bytes the reference produces once it recognises the decompressor. A detection in it is a detection in the program itself. Nor does it lose one: the later decompressor is read only when none of the NRV streams gives an image, so an image the reference scans, from data that decodes as an NRV stream under that decompressor, is kept and scanned as the reference scans it. Decided by the supervisor under the owner's delegated authority (#333).

## A file identical to one the scan time limit cut short is still scanned

- **Debar reports**: each file's own verdict and detections, as when it is scanned alone, even when an identical file earlier in the same run reached the scan time limit.
- **The reference scanner reports**: `OK` for the later file, in the same command run or the same daemon, even when that file is detected when scanned on its own. It needs a file that runs past the time limit, 120 seconds by default.
- **Settings that matter**: the reference scanner's scan cache (`--disable-cache`, `DisableCache`, on by default) and its time limit (`--max-scantime`, `MaxScanTime`).
- **Proved by**: `specs/scan-verdicts.lazyspec.md`, "Every File Gets The Same Verdict And Detections However Many Files Are Scanned At Once", which covers it only in general (see Gaps).
- **Never a false positive because**: the detection is the one the reference scanner makes when it scans that file on its own, or with `--disable-cache`.

## A regular expression that exhausts the reference scanner's matching limits still matches

- **Debar reports**: the logical signature whose regular expression matches the content, when the expression has a form that needs no backtracking: the backtracking bounds do not apply to it, and its work counts against `limits.scan-time` like any other matching. One that needs backtracking is bounded by `limits.regular-expression-steps` and `limits.regular-expression-choices`, whose defaults, 100,000 and 2,000, are the pinned reference version 1.5.4's defaults for its match and recursion limits.
- **The reference scanner reports**: `OK` unless another signature matches, when matching that expression passes its match or recursion limit.
- **Settings that matter**: `--pcre-match-limit` and `--pcre-recmatch-limit` (`PCREMatchLimit`, `PCRERecMatchLimit`) at their defaults.
- **Proved by**: the test `an_expression_that_exhausts_a_backtracking_engines_step_limit_still_matches` in `crates/matching/tests/plug_in_subsignatures.rs`; no requirement yet (see Gaps).
- **Never a false positive because**: the expression does match the content. The reference scanner makes the same detection with those limits raised.

## A regular expression with the global flag that can match empty text does not stop the scan

- **Debar reports**: the rest of the file scanned and detected as usual.
- **The reference scanner reports**: nothing found from that point on, after running to its scan time limit: `OK`, or `Heuristics.Limits.Exceeded.MaxScanTime FOUND` with `--alert-exceeds-max`, unless something was detected before.
- **Settings that matter**: a logical signature whose regular expression has the `g` flag and can match empty text, and the reference scanner's scan time limit.
- **Proved by**: no requirement or test yet (see Gaps).
- **Never a false positive because**: the detections are of signatures matching the file's later content as written, which the reference scanner makes on that content when the stalling signature is not loaded. No option lifts the miss, and keeping this kind is a person's decision, recorded on [#152](https://github.com/debar-security/debar/pull/152#issuecomment-7367664576). The proof of each such detection is still outstanding (Constitution §1).

## An Excel workbook with an unreadable macro sheet still has its streams matched

- **Debar reports**: each stream of the workbook matched as an object of its own, as in any OLE2 document.
- **The reference scanner reports**: `OK` for such a workbook unless the file's own bytes match, even when one of its streams holds a signature's content.
- **Settings that matter**: OLE2 scanning and macro reading at their defaults. Debar does not read macro sheets yet.
- **Proved by**: `specs/ole2-documents.lazyspec.md`, "An OLE2 Document's Streams Are Scanned As Objects Of Their Own", which covers it only in general (see Gaps).
- **Never a false positive because**: the streams are the ones the reference scanner matches in a workbook whose macro sheet it can read. No option lifts the miss, and keeping this kind is a person's decision, recorded on [#152](https://github.com/debar-security/debar/pull/152#issuecomment-7367664576). The proof of each such detection is still outstanding (Constitution §1).

## Inputs that stop the reference scanner get a verdict

- **Debar reports**: a verdict for every file, as for any other input.
- **The reference scanner reports**: no result line for the file, because it stops. One case is an `SL+n` signature scanned against an ELF file with no sections.
- **Settings that matter**: custom databases only. No signature in the official databases causes this.
- **Proved by**: no requirement yet (see Gaps). Constitution §8 forbids Debar from aborting on any input, and every format module is fuzzed against it.
- **Never a false positive because**: no detection is added. A signature placed in a section the file does not have does not match.

## Version information beyond the reference scanner's walk

- **Debar reports**: a signature placed at `VI` detected when its pattern starts at a string's key in any version resource a Windows executable's resource directory lists. That includes three cases the reference scanner misses: a key in the seventeenth or a later version resource; a key listed by a resource directory whose named and numbered entries together number 65,536 or more; and a key listed after a language directory that cannot be read.
- **The reference scanner reports**: `OK` unless another signature matches, when the only matching key lies in one of those three places.
- **Settings that matter**: none; any `.ldb` or `.ndb` signature with offset `VI`.
- **Proved by**: `specs/executables.lazyspec.md`, "A Signature Placed In A Windows Executable's Version Information Is Detected Where The Reference Scanner Places It".
- **Never a false positive because**: the pattern matches at a version-information key, as the signature is written. The reference scanner detects the same signature on a file whose only version resource holds that key.

## A blocked certificate stays detected when the file's digest matches

- **Debar reports**: the blocking certificate rule's name for a Windows executable whose signature embeds a blocked certificate, with every match asked for, through every interface.
- **The reference scanner reports**: with `--allmatch`, the rule's name and then `OK` with exit code 0 for the same file when the signature's own structure stops being read after the block but the digest it gives for the file matches, for example when the signer's information cannot be read. Without `--allmatch` it reports the rule's name, as Debar does.
- **Settings that matter**: every match (`--allmatch`, `matching.every-match`), and a certificate rule that blocks a certificate the signature embeds.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "A Blocked Certificate Stays Detected When Every Match Is Asked For, Even Where The File's Digest Matches".
- **Never a false positive because**: the reference scanner reports the same rule's name for the same file, both without `--allmatch` and on its own result line with it, before it reports the file clean.

## An icon the reference scanner judges alike on only one of its builds is detected

- **Debar reports**: a logical signature naming `IconGroup1` or `IconGroup2` detected when a Windows executable's icon is like an icon signature in the named groups as the reference scanner judges it on amd64 or on arm64, whichever platform Debar runs on.
- **The reference scanner reports**: the detection on one of its builds and `OK` on the other, for an icon whose likeness to an icon signature lies within rounding of the threshold. Run on the same file, databases and settings, its amd64 and arm64 builds disagree on a few such icons.
- **Settings that matter**: none; any `.ldb` signature with `IconGroup1` or `IconGroup2`, and `MaxIconsPE` (`--max-iconspe`, `limits.icon-group-entries`) at a value that reaches the icon.
- **Proved by**: `specs/executables.lazyspec.md`, "A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected".
- **Never a false positive because**: the detection is one the reference scanner itself makes on the same file, databases and settings, on its other build, under the same signature name and class.

## An icon under a resource directory of more than 65,535 entries is compared

- **Debar reports**: the detection of a logical signature naming `IconGroup1` or `IconGroup2` when the icon that matches is listed under a resource directory whose named and ID entries together number more than 65,535.
- **The reference scanner reports**: `OK` for such an executable, where it detects the same icon listed under a directory of fewer entries.
- **Settings that matter**: none beyond those of the case above.
- **Proved by**: `specs/executables.lazyspec.md`, "A Windows Executable Whose Icon Is Like An Icon Signature In The Named Groups Is Detected".
- **Never a false positive because**: the icon Debar detects is in the file, as an extraction independent of Debar shows, and the reference scanner detects that same icon under the same signature names and class when an ordinary executable holds it. The proof, run on both of the reference scanner's builds, is recorded in the study folder. Admitted by the owner's decision on pull request #209.

## A signature naming a digest or signature algorithm Debar does not know never trusts

- **Debar reports**: the detections of a Windows executable whose Authenticode signature would verify through a trusting certificate rule but names a digest algorithm other than MD5, SHA-1, SHA-256, SHA-384 or SHA-512 in its signed data, signer, countersignature or signed content, or a signature algorithm other than RSA over one of those in its signer, countersignature or certificates.
- **The reference scanner reports**: `OK` for the same file when the rest of the signature verifies.
- **Settings that matter**: trusting certificate rules (`.crb`).
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "A Windows Executable Whose Signature Verifies Through A Trusting Rule Is Trusted And Not Scanned".
- **Never a false positive because**: the detections are of signatures matching the file as written, and the reference scanner makes them for the same file without a trusting rule. Blocking is unchanged: a certificate naming an unknown algorithm is still read and blocked. The reference trusts such a file, and its one option that removes that trust (`--nocerts`, `DisableCertCheck`) turns every certificate check off with it, so the same-trust proof Constitution §1 asks for cannot come from the reference: this kind is admitted by the owner's decision on pull request #226 as coming from a reference defect no option lifts, and the proof owed for each detection of it (the content shown in the file by an extraction independent of Debar, and the reference detecting that content with the same trust and context) is outstanding.

## A trusting rule issues no certificate whose validity starts before the rule's

- **Debar reports**: the detections of a Windows executable whose Authenticode chain reaches a trusting certificate rule only through a certificate the rule signed, when that certificate's validity starts before the rule's own start date.
- **The reference scanner reports**: `OK` for the same file when the rest of the signature verifies.
- **Settings that matter**: trusting certificate rules (`.crb`) that give a start date.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "A Windows Executable Whose Signature Verifies Through A Trusting Rule Is Trusted And Not Scanned".
- **Never a false positive because**: the detections are of signatures matching the file as written, and the reference scanner makes them for the same file without a trusting rule. A rule that leaves its start date empty is unaffected. The reference trusts such a file, and its one option that removes that trust (`--nocerts`, `DisableCertCheck`) turns every certificate check off with it, so the same-trust proof Constitution §1 asks for cannot come from the reference: this kind is admitted by the supervisor's decision on pull request #226, under the owner's secure-defaults rule, and the proof owed for each detection of it (the content shown in the file by an extraction independent of Debar, and the reference detecting that content with the same trust and context) is outstanding.

## A countersignature counts only within the time-stamping certificate's own validity

- **Debar reports**: the detections of a Windows executable whose signature is trusted only through a legacy countersignature whose signing time falls outside the time-stamping certificate's own validity.
- **The reference scanner reports**: `OK` for the same file when the signing time falls within the signer's validity and the countersignature verifies.
- **Settings that matter**: trusting certificate rules (`.crb`) that trust a time-stamping certificate.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "An Executable's Signer Must Be Valid At The Validity Moment".
- **Never a false positive because**: the detections are of signatures matching the file as written, and the reference scanner makes them for the same file without a trusting rule. The reference trusts such a file, and its one option that removes that trust (`--nocerts`, `DisableCertCheck`) turns every certificate check off with it, so the same-trust proof Constitution §1 asks for cannot come from the reference: this kind is admitted by the supervisor's decision on pull request #226, under the owner's secure-defaults rule, and the proof owed for each detection of it (the content shown in the file by an extraction independent of Debar, and the reference detecting that content with the same trust and context) is outstanding.

## A trusted executable's certificate table is scanned, and one holding more than its signature is not trusted

- **Debar reports**: the detections of a Windows executable whose Authenticode signature verifies through a trusting certificate rule when its certificate table holds anything a signature detects, including bytes the signature does not cover, such as revocation lists, unsigned attributes or other unsigned elements of the signed data; the whole table is scanned as an object inside the executable before the signature may trust it. It also reports the detections of such an executable whose table declares a length that neither equals the security directory entry's size nor rounds up to it at a multiple of 8, or holds more than 7 zero bytes of alignment after the signature.
- **The reference scanner reports**: `OK` for the same file when the signature verifies through a trusting certificate rule.
- **Settings that matter**: trusting certificate rules (`.crb`); `matching.certificate-trust`; `limits.certificate-trust-time`, which the table's scan counts against; the limits, since a table the limits refuse to scan leaves the executable untrusted.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "A Trusted Executable's Certificate Table Is Still Scanned" and "An Executable Is Trusted Only When Its Certificate Table Holds Nothing But Its Signature".
- **Never a false positive because**: the detections are of signatures matching the file as written, and the reference scanner makes them for the same file without a trusting rule; the bytes they are found in are outside what the signature covers, so its trust says nothing about them. The reference trusts such a file, and its one option that removes that trust (`--nocerts`, `DisableCertCheck`) turns every certificate check off with it, so the same-trust proof Constitution §1 asks for cannot come from the reference: this kind is admitted by the owner's decision on pull request #226 as coming from a reference defect no option lifts, and the proof owed for each detection of it (the table's content shown in the file by an extraction independent of Debar, and the reference detecting that content with the same trust and context) is outstanding.

## An executable Debar would have to decode again is never trusted

- **Debar reports**: in native mode, the detections of a signed Windows executable nested in another file, such as a stream of a PDF document, when Debar does not hold its decoded content and would have to decode it again to read it once more. Such an executable is scanned exactly as with `matching.certificate-trust` off, even when its Authenticode signature verifies through a trusting certificate rule.
- **The reference scanner reports**: `OK` for that executable's content when its signature verifies through a trusting certificate rule.
- **Settings that matter**: `memory.produced-bytes`, when it leaves no room to hold the decoded executable; trusting certificate rules (`.crb`); `matching.certificate-trust`.
- **Proved by**: the tests `an_executable_whose_bytes_are_produced_again_is_never_judged_for_trust` in `crates/scan/tests/signature_trust.rs` and `an_executable_in_a_stream_produced_again_is_scanned_as_with_trust_off` in `acceptance/tests/executable_signatures_lazyspec.rs`; no requirement of its own.
- **Never a false positive because**: the detections are of signatures matching the executable's content as written, and the reference scanner makes them for the same content without a trusting rule. With a `memory.produced-bytes` large enough to hold the executable, Debar trusts it as the reference does. The proof of each such detection with the same trust and context (Constitution §1) is outstanding, as for the other trust kinds on this page.

## An executable whose signature's judgement does not fit `memory.signature-trust` is never trusted

- **Debar reports**: in native mode, the detections of a signed Windows executable, at top level or nested, when judging its signature needs more memory than `memory.signature-trust`, with that limit named. Such an executable is scanned as with `matching.certificate-trust` off, whole, so one with no detection is still nothing found, with the limit named beside it.
- **The reference scanner reports**: `OK` for the same file when its signature verifies through a trusting certificate rule.
- **Settings that matter**: `memory.signature-trust`; trusting certificate rules (`.crb`); `matching.certificate-trust`. `memory.produced-bytes` does not change it.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "Reading An Executable's Signature Holds Memory That Does Not Grow With The Signature", and `specs/start-and-memory.lazyspec.md`, "What A Signature Sees Does Not Depend On How Many Produced Bytes Are Held".
- **Never a false positive because**: the detections are of signatures matching the file as written, and the reference scanner makes them for the same file without a trusting rule. With the default `memory.signature-trust`, which is over 50 times what the largest real signatures measured need, Debar trusts the file as the reference does. The proof of each such detection with the same trust and context (Constitution §1) is outstanding, as for the other trust kinds on this page.

## A RAR marker in the last bytes of the first 2 MiB is found

- **Debar reports**: the detections in the files of a RAR archive whose marker, in an object that starts with `Rar!` but not with a marker, starts after offset 2,097,136 and lies wholly within the first 2 MiB. The archive is extra content: its entries are not tested against container signatures. A compressed file is decoded as in any archive of its version, under the same `memory.decoder` limit (`specs/rar-archives.lazyspec.md`, the requirements on decoding each RAR version); one of a method only Debar decodes is unproved besides, and names `not-built` (`specs/rar-archives.lazyspec.md`, "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content"); one of a method no extractor decodes is not scanned and names `undecoded-compression` (`docs/not-scanned.md`, "Compressed RAR files"). A file is scanned only when its size and CRC-32 equal those its header lists, as the extraction that admits this kind keeps it; any other file is not scanned yet and names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet").
- **The reference scanner reports**: nothing in that archive.
- **Settings that matter**: RAR archive scanning on (the default), and `limits.extra-files`, `limits.extra-size` and `limits.added-scan-time` (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Is Read From Its Marker".
- **Never a false positive because**: each detection is one the reference scanner makes on the same archive when fewer bytes come before its marker.
- **Admitted by**: the comparison harness's verified cause `rar-extra-content` (its pull request 43): an extractor independent of Debar, 7-Zip, finds the archive at its marker and extracts each file, stored or compressed, decoding a compressed one with 7-Zip's own decoder and keeping it only when its size and CRC-32 equal those its header lists; a file Debar scans there is proved only when its SHA-256 equals that extraction, and each detection Debar makes there passes only when the reference scanner makes it on that content under the carrier's trust and context.

## A RAR 5 self-extracting archive is opened

- **Debar reports**: the detections in the files of a RAR 5 archive carried inside another file, such as a RAR 5 self-extractor, whose end block ends the carrier, with the archive scanned as an object one level below the carrier, from its marker to the end of its end block. An archive that other bytes follow, or whose end block or headers cannot be read whole, is not scanned yet and names `not-built` or `damaged-structure` (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet"). A whole RAR 5 archive, its marker, main header and every header up to its end block read, whose end block ends a carrier whose own bytes are not searched for the types inside them (a ZIP, gzip, tar, old CPIO, Office Open XML, Hangul, TNEF or partition object not itself found at an offset in another object) is not scanned yet and names `not-built` (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet"); any other RAR 5 marker in such a carrier is neither acted on nor named (`docs/not-scanned.md`, "RAR 5 archives that do not end an archive not searched for embedded types"). A RAR 5 archive lying whole in the bytes one scanned file of the carrier carries unchanged, such as a stored file of a 7z, CAB, ZIP or tar, is neither acted on nor named in the carrier when that file's own scan finds it there (`specs/rar-archives.lazyspec.md`); any other is found and named. It is extra content (`specs/extra-content.lazyspec.md`): it is scanned after every other object of the file, under its own limits. Its stored files are scanned, and its compressed ones are decoded as in any RAR 5 archive, under the same `memory.decoder` limit (`specs/rar-archives.lazyspec.md`, "A RAR 5 Archive's Compressed Files Are Decoded And Scanned As Objects Of Their Own"). A file is scanned only when its size and CRC-32 equal those its header lists, as the extraction that admits this kind keeps it; any other file is not scanned yet and names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet").
- **The reference scanner reports**: only what the carrier's own bytes match; it opens a RAR 1.5 to 4.x archive inside another file, but not a RAR 5 one.
- **Settings that matter**: RAR archive scanning on (the default), and `limits.extra-files`, `limits.extra-size` and `limits.added-scan-time`.
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Archive Inside Another File Is Scanned From Its Marker".
- **Never a false positive because**: each detection is one the reference scanner makes when that RAR 5 archive is scanned on its own. Finding the archive never changes how the carrier is typed or which of the reference's own findings inside it are acted on.
- **Admitted by**: the comparison harness's verified cause `rar-extra-content` (its pull request 43): an extractor independent of Debar, 7-Zip, finds the RAR 5 archive inside its carrier, lists it with nothing after it, carves its `Physical Size` bytes from its marker, which are exactly the object Debar scans, and extracts each file, stored or compressed, decoding a compressed one with 7-Zip's own decoder and keeping it only when its size and CRC-32 equal those its header lists; a file Debar scans there is proved only when its SHA-256 equals that extraction, and each detection Debar makes there passes only when the reference scanner makes it on that content under the carrier's trust and context.

## A RAR 1.4 self-extracting archive is named as not wholly scanned

- **Debar reports**: in native mode, a file marked `RSFX` at offset 28 that holds a RAR 1.4 archive, as a RAR 1.4 self-extractor does, is not wholly scanned: `debar scan` reports an `extra-not-scanned` finding naming `not-built`, and no detection from the archive. Only `debar comparison-report --unproved-extra-content` scans the archive, from its `RE~^` marker to the file's end, as extra content.
- **The reference scanner reports**: only what the carrier's own bytes match; it does not find a RAR 1.4 archive inside another file.
- **Settings that matter**: RAR archive scanning on (the default), and `limits.extra-files`, `limits.extra-size` and `limits.added-scan-time`.
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Archive Inside Another File Is Scanned From Its Marker".
- **Never a false positive because**: no detection in the archive is reported until a comparison proves it, and none can yet: no extractor independent of Debar opens RAR 1.4 (`docs/not-scanned.md`, "RAR 1.4 self-extracting archives").

## RAR entries after one that continues into a missing volume are scanned

- **Debar reports**: the detections in the files of a RAR archive marked as a volume that follow an entry continuing into a next volume when that entry is a directory or an encrypted file, up to the first header that is not whole, at which the walk ends naming `damaged-structure`. After any other split entry, the reference scanner tests and scans the entries that follow, and so does Debar; after a split file a size limit refuses, the entries are not scanned yet (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet"). Those entries are not tested against container signatures. A compressed file is decoded as in any archive of its version, under the same `memory.decoder` limit (`specs/rar-archives.lazyspec.md`, the requirements on decoding each RAR version); one of a method only Debar decodes is unproved besides, and names `not-built` (`specs/rar-archives.lazyspec.md`, "A RAR File Of A Method Only Debar Decodes Is Scanned As Unproved Extra Content"); one of a method no extractor decodes is not scanned and names `undecoded-compression` (`docs/not-scanned.md`, "Compressed RAR files"). A file is scanned only when its size and CRC-32 equal those its header lists, as the extraction that admits this kind keeps it; any other file is not scanned yet and names `damaged-structure`, or `not-built` when its header lists no CRC-32 or no size (`docs/not-scanned.md`, "RAR content beyond the reference no comparison proves yet").
- **The reference scanner reports**: no detection in those entries and nothing tested for them; it reports only what the entries before them hold.
- **Settings that matter**: RAR archive scanning on (the default), and `limits.extra-files`, `limits.extra-size` and `limits.added-scan-time`; the files are extra content (`specs/extra-content.lazyspec.md`).
- **Proved by**: `specs/rar-archives.lazyspec.md`, "A RAR Split Across Volumes Is Read As The One Volume Scanned".
- **Never a false positive because**: each detection is one the reference scanner makes on the same file in an archive without the split entry before it.
- **Admitted by**: the comparison harness's verified cause `rar-extra-content` (its pull request 43): an extractor independent of Debar, 7-Zip, finds the entries after a skipped split directory or encrypted entry, in a volume it lists without error, and extracts each file, stored or compressed, decoding a compressed one with 7-Zip's own decoder and keeping it only when its size and CRC-32 equal those its header lists; a file Debar scans there is proved only when its SHA-256 equals that extraction, and each detection Debar makes there passes only when the reference scanner makes it on that content under the carrier's trust and context.

# Gaps

Entries 2 to 6 have no requirement of their own yet. [#155](https://github.com/debar-security/debar/issues/155) lists what each needs.

## A 7z file decoded before a later failure in its folder is found is scanned

- **Debar reports**: the file as an object one level below the archive, and any detection in it, together with `damaged-structure` among the limits reached. This covers the first file the walk reaches in a 7z folder, when the folder fails to decode, or fails its own check, more than 64 KiB past that file's end, and a file of a folder after the x86 or ARM branch filter decoded before such a failure, which holds its filtered bytes.
- **The reference scanner reports**: the first file not scanned, and, after a branch filter's failure, the later files with their branches not converted back, which fail their own checks where they have them.
- **Settings that matter**: none.
- **Proved by**: `specs/seven-zip-archives.lazyspec.md`, "A 7z File Is Scanned Before Its Folder Is Decoded Far Past It" and "A 7z Folder That Fails To Decode Has Its First File Unscanned And The Rest Cut From What Was Decoded".
- **Never a false positive because**: the bytes scanned all come before the damage, and they are the bytes the reference scanner scans for that file in the same archive without the later damage.
