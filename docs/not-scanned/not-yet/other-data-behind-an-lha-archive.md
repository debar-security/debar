# Other data behind an LHA archive

- **What**: Data of another kind that follows an LHA archive's last file, such as uuencoded text or a gzip file.
- **What Debar does instead**: It is matched as the bytes of the file that holds it. Nothing is unpacked from it and nothing names it, so a file with nothing detected can be `clean`. A further LHA archive, and what is left of a damaged LHA header, are found there (`specs/lha-archives.lazyspec.md`).
- **Why**: What stands behind an archive's last file belongs to no format Debar has recognised there, as with the other archives it opens.
- **Status**: No.
