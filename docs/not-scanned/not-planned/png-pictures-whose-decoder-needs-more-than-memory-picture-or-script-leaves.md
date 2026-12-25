# PNG pictures whose decoder needs more than memory.picture-or-script leaves

- **What**: A PNG picture whose decoder's own allocations, such as an inflated colour profile or text chunks, would exceed what `memory.picture-or-script` leaves after Debar's own working rows. The decoder is given half of what remains, never more than the reference's 512 MiB bound; this is reached only near a profile or text chunks of 1 GiB or more under the 2 GiB default.
- **What Debar does instead**: The picture is not decoded and gets no hash, though the reference scanner might hash it. The file is not wholly scanned: a `not-scanned` finding with `limit` `picture` and `setting` `memory.picture-or-script` (`specs/picture-fingerprints.lazyspec.md`, "A Picture Larger Than memory.picture-or-script Allows Is Not Decoded, And The Setting Is Named"). Raising `memory.picture-or-script` decodes it.
- **Why**: Not planned: every decoder allocation is held to the memory the setting promises, and a picture refused by it is named, never silently left unhashed.
- **Status**: Not planned. The owner accepted it on 2026-12-11; a setting decides it.
