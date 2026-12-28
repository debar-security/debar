# Where the seeds come from

Small ordinary files, one folder a format, which the cost search changes into others. None comes from outside this repository: each is made by one of these, from text and data written in it.

| Seeds | Made by |
| --- | --- |
| Those named for a builder, the packed executables, and the archives, BinHex files, help files, InstallShield installers, NSIS installers, OLE2 documents, RTF, OneNote sections, Symbian packages, documents that are XML, pictures encrypted PDFs, and uuencoded and CryptFF files the acceptance tests' builders write | `./in-toolchain cargo run -p acceptance --example cost_search_seeds -- DIRECTORY` |
| Every other: archives by `zip`, `gzip`, `bzip2`, `xz` and `bsdtar`; documents by `textutil`; pictures by `sips`; Mach-O files by `clang` and `lipo`; PDFs by `qpdf`; and the rest by small writers in the script | `python3 -I cost-search/seed-makers/from_programs.py DIRECTORY`, on a Mac |
| `own_signatures` | written by hand: each folder holds signature files and the `object` they are matched against |

Made again, a seed is the same but for the few whose program writes the time, a file's inode number, a random value or its own version into the file.

A new seed is an ordinary file, never one shaped to be costly: the search is only worth running if it finds those by itself.
