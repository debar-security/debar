# A blocked certificate stays detected when the file's digest matches

- **Debar reports**: the blocking certificate rule's name for a Windows executable whose signature embeds a blocked certificate, with every match asked for, through every interface.
- **The reference scanner reports**: with `--allmatch`, the rule's name and then `OK` with exit code 0 for the same file when the signature's own structure stops being read after the block but the digest it gives for the file matches, for example when the signer's information cannot be read. Without `--allmatch` it reports the rule's name, as Debar does.
- **Settings that matter**: every match (`--allmatch`, `matching.every-match`), and a certificate rule that blocks a certificate the signature embeds.
- **Proved by**: `specs/executable-signatures.lazyspec.md`, "A Blocked Certificate Stays Detected When Every Match Is Asked For, Even Where The File's Digest Matches".
- **Never a false positive because**: the reference scanner reports the same rule's name for the same file, both without `--allmatch` and on its own result line with it, before it reports the file clean.
