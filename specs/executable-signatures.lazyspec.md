> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Executable signatures

What the certificate rules do to a Windows executable that carries an Authenticode signature: the certificates the signature embeds are read as the reference scanner reads them, one a blocking rule names is detected, and a signature that verifies through a trusting rule trusts the executable.

## A Windows Executable Whose Signature Embeds A Blocked Certificate Is Detected Under The Rule's Name

- A certificate is blocked by a rule with its subject and public key's modulus, and with its serial unless the rule does not compare serials; the key's exponent is not compared.
- The detection is reported under the rule's name, or `(unnamed CRB rule)` for a rule without one, and its class follows that name as for any other signature.
- A rule whose name makes it potentially unwanted is reported as potentially unwanted whatever the potentially-unwanted settings and categories say.
- It is detected whether or not the signature or its signer verifies, and when the executable was changed after it was signed.
- Asked for every detection, each blocking rule that matches a certificate the signature embeds is reported once, however many embedded certificates it matches.
- A certificate that several blocking rules match is reported under one of them only, the last rule kept; a later rule that repeats a kept one, such as one comparing serials after one that does not, is dropped at load.
- A blocking rule for a certificate the signature does not embed detects nothing.
- An executable inside an archive is detected as it is alone.

## No Certificate Is Blocked Where The Reference Scanner Does Not Reach The Certificates

- Nothing is blocked where the executable's header does not parse.
- The security directory entry must lie within the headers.
- The certificate table must end the file, start no earlier than the end of the security directory entry, and begin with revision 2.0 and the PKCS#7 signed-data type.
- The signed data must have version 1, exactly one digest algorithm, Authenticode content and a certificate list.
- A length written with more bytes than it needs is read; an indefinite length is not.
- Bytes after the first signature in the table are ignored.
- A certificate list damaged where a certificate should start blocks nothing, not even a certificate read before the damage, and the damage is recorded as a broken-structure fact about the executable, which names no limit, raises no alert and leaves the executable wholly scanned, with limit alerts on or off.

## A Certificate The Reference Scanner Skips Is Never Blocked

- A certificate whose validity does not end after it starts is skipped, reading a four-digit year as the reference scanner does: 2051 reads as 2020.
- A certificate whose key is not RSA of 1,024 to 4,096 bits is skipped.
- A version 2 certificate is skipped, as is one signed with MD2 or whose two signature algorithms differ.
- When a certificate's two signature algorithms are compared, one Debar does not know counts as SHA-512 with RSA, so such a certificate beside SHA-512 with RSA is still blocked.
- The other certificates in the same signature are still tested.

## A Blocked Certificate Stays Detected When Every Match Is Asked For, Even Where The File's Digest Matches

- Asked for every detection, the blocking rule's name is reported even where the digest the signature gives for the file matches the file.
- The reference scanner can drop that detection and report the file clean; this is a deliberate detection beyond it, listed in `docs/beyond-the-reference/`.

## Reading An Executable's Signature Holds Memory That Does Not Grow With The Signature

- A signature whose algorithm identifier is declared 16 MiB long adds less than 1 MiB to a scan's peak heap over the same file with a certificate table that is not read.
- So does a signature embedding 20,000 copies of one certificate.
- What the trust check keeps for each distinct embedded certificate, and its bookkeeping while judging them, counts against `memory.certificate-trust`, never against `memory.produced-bytes`; a signature whose certificates do not fit there does not trust the executable, which is scanned as any other, and `memory.certificate-trust` is named as a limit reached.

## A Windows Executable Whose Signature Verifies Through A Trusting Rule Is Trusted And Not Scanned

- With `matching.certificate-trust` on, the signature trusts the executable when its signer's certificate is embedded and trusted for signing code, the signer's signature over the signed attributes verifies, those attributes give the digest of the signed content, and the signed content gives the executable's Authenticode digest.
- An embedded certificate is trusted directly by a trusting rule with its subject and the rule's public key, its serial unless the rule does not compare serials, a validity starting no earlier than the rule's, and uses within the rule's.
- A trusting rule trusts a certificate directly only when its key-usage and basic-constraints extensions agree on whether it may sign certificates, so that the order they are listed in does not change the result.
- An embedded certificate is also trusted when a trusted certificate that may sign certificates, or a trusting rule, signed it; its code-signing and time-stamping uses are then no wider than its issuer's.
- Where one trusting rule that signed an embedded certificate allows all of its uses, it has them all. Otherwise it may sign code, or stamp time, only when every trusting rule and trusted certificate that signed it and allows it either use allows that one. So the order of rules and certificates changes nothing, and an issuer refused for its dates or its authority still narrows what it signed: a wider one never takes its place.
- Where several trusted certificates have the issuer, the serial and the key a signature was made with, the signature counts only at moments within the validity of each.
- An embedded certificate signs another for itself only when its basic constraints name it an authority and neither they nor its key usage deny it that.
- A trusting rule signs an embedded certificate only when the rule may sign certificates and the certificate's validity starts no earlier than the rule's.
- A trusting rule signs what its authority issued whether or not the signature embeds a certificate with the rule's subject. Where it embeds the very certificate the rule names, with the rule's subject, its public key and, unless the rule does not compare serials, its serial, the rule signs only what one such certificate may sign. That certificate need not name itself an authority, because the rule does; it may sign nothing when its basic constraints or key usage deny it that, or when it is of version 3 and has no extensions. The rule also signs any certificate with its own subject and key.
- A trusted embedded certificate signs another only when the other's validity starts within its own.
- Judging trust, and scanning the certificate table before it, count against `limits.certificate-trust-work`, never against `limits.scan-work`.
- They read the scanned file outside `limits.reads-per-scanned-byte`.
- Within one scan, the same signature over the same digest under the same key is verified once, so the certificates many executables share cost their verification once; what is remembered is held in what a judgement leaves free of `memory.certificate-trust`, and gives way to a judgement that needs its room.
- The default of `limits.certificate-trust-work` is 50 s.
- Once `limits.certificate-trust-work` is spent, the executable is untrusted and scanned as any other, and no limit is named.
- Once `limits.certificate-trust-work` is spent, including when a regular expression in a certificate table cannot reserve the work it needs, no later executable in the same scan is trusted by its signature.
- The scan's own work, file-count and scan-size allowances are the same with `matching.certificate-trust` on and off, and an executable trusted by its signature leaves the rest of its share to what follows it, so whatever is blocked or detected outside such an executable with it off is blocked or detected with it on, unless what follows takes the room under `limits.scan-size` that the trusted executable left; the limit is then named.
- A file holding no executable trusted by its signature gives the same verdict, detections, limits reached and completion with `matching.certificate-trust` on and off, but for `memory.certificate-trust`, named with it on when a judgement did not fit, and `spill-space`, named with it on when the spill could not keep the copy of a certificate table the judgement reads.
- An executable whose bytes would have to be produced again to be read once more, such as one in an OLE2 stream, is never judged for trust and is scanned as with `matching.certificate-trust` off.
- An executable in a PDF stream is judged for trust whether `memory.produced-bytes` holds the stream or the spill keeps it.
- Signatures are RSA with PKCS#1 v1.5 padding over MD5, SHA-1, SHA-256, SHA-384 or SHA-512; a signature, countersignature or certificate naming any other digest or signature algorithm does not trust the executable.
- A signature written with leading zero bytes verifies when, without them, it is at most one byte shorter than the key's modulus.
- No signature verifies whose value is not below the key's modulus.
- A trusted executable reports no detection and its verdict is trusted: none of its signatures or hashes are matched and nothing inside it but its certificate table is scanned. An archive holding it is scanned as usual.
- An executable that embeds a blocked certificate is never trusted by its signature.
- An executable changed after it was signed in a way that breaks its Authenticode digest, or whose chain or signatures do not verify, is scanned as any other; the digest leaves out the checksum field and the certificate table, so a change to those alone does not.

## A Certificate Trusted By A Rule Must Carry The Rule's Public Key

- An embedded certificate is trusted directly by a trusting rule only when its public key's modulus and exponent are both the rule's.
- No signature verifies under a public exponent below 3.
- No signature verifies under a public exponent wider than 32 bits.

## An Executable Is Trusted Only When Its Certificate Table Holds Nothing But Its Signature

- The length the certificate table declares must equal the size the security directory entry gives it, or round up to it at a multiple of 8, and the signature must end within the declared length.
- After the signature, the table may hold at most 7 bytes, each of them zero.
- Otherwise the executable is scanned as any other; the certificates its signature embeds are still read and blocked.

## A Trusted Executable's Certificate Table Is Still Scanned

- Before its signature trusts an executable, the whole certificate table is scanned as an object inside it, checked against what remains of the limits like any other, but spending none of the scan's file-count and scan-size allowances; its work counts against `limits.certificate-trust-work`.
- A detection in the table, such as one in bytes the signature does not cover, leaves the executable untrusted and scanned as any other; the table's own scan reports nothing, so what is reported is what scanning the executable finds.
- A table the limits refuse to scan, or whose scan reaches any limit, leaves the executable untrusted, scanned as any other, and no limit is named for it.
- `debar comparison-report` does not list the table, whether or not the executable is trusted: scanned only before trust, it reports nothing.

## matching.certificate-trust Turned Off Trusts No Executable By Its Signature

- `matching.certificate-trust` is on by default.
- Turned off, an executable whose signature verifies through a trusting rule is scanned as any other, and its detections are reported.
- Turned off, a certificate a blocking rule names is still detected.

## An Executable's Signer Must Be Valid At The Validity Moment

- Without a countersignature that verifies, the signer's certificate must be valid at the validity moment, `matching.certificate-validity-time`.
- By default the validity moment is the time of the scan.
- Set to `databases`, it is the newest build time the loaded signed databases record; an unsigned database's build time never counts, and with none recorded, a signature without a legacy countersignature that verifies does not trust the executable, which is scanned as any other; one with such a countersignature still trusts it.
- Set to a fixed moment, the same file, databases and settings give the same verdict on every run.
- A countersignature by a certificate trusted for time stamping, signed at a time within both the signer's validity and its own, trusts the executable at any moment; one that does not verify keeps the signature from trusting it.
- A countersignature's signing time is read within its field; one written as GeneralizedTime counts only when it falls within the signer's validity both as written and with its year read as its first two digits twice.
- A countersignature's signing time counts only on a day its month has, in every year it is read in.
- A certificate's validity time or a countersignature's signing time grants trust only when its field holds it written in full, with seconds: 13 bytes as UTCTime, 15 as GeneralizedTime.
- A certificate's validity grants trust only where it holds both as its times are written and with a GeneralizedTime year read as its first two digits twice: the signer's at the validity moment, and an embedded issuer's at the start of the certificate it signs.
- Judged against the validity moment, a certificate's validity grants trust only where it holds in every time zone, from 12 hours after its start to 14 hours before its end; a trusting rule trusts a certificate directly only when the certificate starts at least 14 hours after the rule's start.
- A timestamp in the RFC 3161 form is not verified: a signature carrying only that needs the validity moment.

## A Certificate Embedded Again Counts Only As Its Earlier Copy

- A certificate with the issuer, serial, subject, key and signature algorithm of one embedded before it, and a validity and uses within that one's, is not read again, even when only its own signature verifies.
