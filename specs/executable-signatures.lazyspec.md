> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Executable signatures

What the certificate rules do to a Windows executable that carries an Authenticode signature: the certificates the signature embeds are read as the reference scanner reads them, and one a blocking rule names is detected.

## A Windows Executable Whose Signature Embeds A Blocked Certificate Is Detected Under The Rule's Name

- A certificate is blocked by a rule with its subject and public key, and with its serial unless the rule does not compare serials.
- The detection is reported under the rule's name, or `(unnamed CRB rule)` for a rule without one, and its class follows that name as for any other signature.
- It is detected whether or not the signature, its signer or the file's digest verifies.
- Asked for every detection, each blocked certificate the signature embeds is detected.
- A blocking rule for a certificate the signature does not embed detects nothing.
- An executable inside an archive is detected as it is alone.

## No Certificate Is Blocked Where The Reference Scanner Does Not Reach The Certificates

- Nothing is blocked where the executable's header does not parse.
- The security directory entry must lie within the headers.
- The certificate table must end the file, start no earlier than the end of the security directory entry, and begin with revision 2.0 and the PKCS#7 signed-data type.
- The signed data must have version 1, exactly one digest algorithm, Authenticode content and a certificate list.
- A length written with more bytes than it needs is read; an indefinite length is not.
- Bytes after the first signature in the table are ignored.

## A Certificate The Reference Scanner Skips Is Never Blocked

- A certificate whose validity does not end after it starts is skipped, reading a four-digit year as the reference scanner does: 2051 reads as 2020.
- A certificate whose key is not RSA of 1,024 to 4,096 bits is skipped.
- A version 2 certificate is skipped, as is one signed with MD2 or whose two signature algorithms differ.
- The other certificates in the same signature are still tested.
