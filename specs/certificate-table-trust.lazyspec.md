> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Certificate table trust

When an executable's signature may trust it, judged by the scan of its certificate table. Proved with a test-only container that lists certificates and carries a certificate table.

## A Signature Is Trusted Only When The Executable's Certificate Table Was Read Whole And Found Clean

- Any damage, stop, limit, nested object or output beyond its allowance met while the certificate table is read means the signature does not trust the executable.
- The file is then scanned as with `matching.certificate-trust` off.
- Its verdict and detections are those with `matching.certificate-trust` off.

## A Signature Never Trusts An Object Something Was Already Detected In

- An executable in which a detection was made before its signature is judged is not trusted by its signature.
- Its verdict and detections are those with `matching.certificate-trust` off.
