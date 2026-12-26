# Known limits

Weaknesses of Debar that are known, open, and kept for after the first release: what each means for you, and what you can do. Each links its issue, and leaves this page when the issue closes. Kinds of file Debar does not open yet are in [What Debar does not scan](./not-scanned/README.md).

Please report a weakness that is not here privately, as [SECURITY.md](../SECURITY.md) says.

## Scanning

**A web page built for it can keep one scan busy for about a minute.** Searching the style text of a page takes far longer than its size suggests when the text is written for that. `limits.scan-work` still ends the scan, and a page it ends with nothing detected is reported as not wholly scanned, never as clean. The setting counts work, not seconds: its default, `5min`, took 30 to 77 seconds on the machines measured. If anyone can send you files, lower it to what you can wait for; the scans of large ordinary files then end early too. [#930](https://github.com/debar-security/debar/issues/930)

**The part of a trusted Windows program that its signature does not cover is not matched by every signature.** Before a program is trusted by its signature, the table that holds the signature is scanned as an object of no particular kind. Signatures written only for Windows programs, or for a set place in one, do not match there. Windows does not load those bytes when it starts the program, though the program can read them itself. To have every program matched whole, set `matching.certificate-trust` to `false`: then no program is trusted by its signature. [#1027](https://github.com/debar-security/debar/issues/1027)

**Two limits stated in certificates are not read when a program is trusted.** Debar does not read how long a chain an authority may sign for. It also lets a signer whose certificate states no purpose, or both, stamp its own signature with a time, which keeps the signature trusted after the certificate expires. The first helps only someone who holds an authority certificate that should not have been issued, the second only the holder of a signer's key. If that matters to you, set `matching.certificate-trust` to `false`. [#1028](https://github.com/debar-security/debar/issues/1028)

**The memory for judging a program's signature is bounded, but not counted exactly.** It counts against `memory.certificate-trust`, `256KiB` by default, but for a small record of what is set aside there. A signed program whose judgement does not fit is scanned like any other, and the result names that setting. Set very low, it is also named for signed programs that could never have been trusted, such as one whose certificate has expired. Keep the default. [#248](https://github.com/debar-security/debar/issues/248)

**A picture can take more memory than `memory.picture-or-script` says.** With that setting at `unbounded`, a small picture can ask for more memory than the system gives. The scanner then crashes, without a result for any file it had not finished. Keep a size there if anyone can send you files. With a size set, what a PNG carries beside its pixels is held as well and not counted, up to about ten times the size of the PNG file. At the defaults the most any picture tried was measured to hold was about 1.4 GB, within the 2 GiB of the setting. If you raise `limits.file-size`, allow each scan about ten times the increase in memory as well, or switch `matching.picture-hashes` off; a file with nothing detected that holds a picture a loaded signature could test is then reported as not wholly scanned. [#912](https://github.com/debar-security/debar/issues/912)

## Databases and updates

**A database's signature is read less strictly than established libraries read it.** The checks take a few encodings those libraries refuse. The digest and the trusted keys are checked in full, and no forged signature was found to pass. There is nothing to do. [#1029](https://github.com/debar-security/debar/issues/1029)

**An own database that shrinks is taken without a word.** A file in `update.own-databases` that keeps its name but holds fewer signatures than before, or only comments, is taken without a warning, so files only the missing signatures detect scan clean. `debar update` warns only of a database whose name is gone. After you change such a file, scan a sample for each signature you rely on. [#1033](https://github.com/debar-security/debar/issues/1033)

**An update says and bounds less than it could.** In none of these cases was `debar update` found to take a forged database. [#1033](https://github.com/debar-security/debar/issues/1033)

- What it prints does not say by which of a database's two forms of signature it was verified, and you cannot ask for the newer one. A database verified by the newer form is kept in `update.directory` with a `.sign` file beside it.
- A mirror reached over plain HTTP can send a request on to another host, at most three times. No answer goes back to the mirror. Name mirrors by `https://`, which are never sent on to plain HTTP.
- `update.directory`, `update.own-databases` and the image's folder are checked for who may write them, but not the folders above. Another user who may write above one can stop an update or change what it is made from, and a refusal names the folder itself, not the one above it. Put them under folders that only root or Debar's own user can write.
- `debar-compiler --databases` compiles a folder that lacks some of the publisher's databases without saying so. Use `debar update --from`, which refuses one unless `update.optional-databases` names what is missing.

## The compiled image

**An image damaged on disk can lose a signature without a word.** When a scanner opens an image it compares only its header and list of sections with their checksum, not the sections themselves. It takes a fault of the disk, or someone with the operator's rights. `debar update` compares every section each time it has taken its databases, new or not, and replaces a damaged image, so run it regularly, and after any fault of the disk. [#1046](https://github.com/debar-security/debar/issues/1046)

**A scanner does not check who may write the folder an image is in**, unless it maps the image from a network folder declared by `image.shared-folder-written-only-by-updater`. Someone who may can put an older image of the same owner back. Let only root or the user who runs `debar update` write that folder and the folders above it. [#1046](https://github.com/debar-security/debar/issues/1046) (Its first point, about a listening socket handed to Debar, touches no program of this release.)

## Containers

**Where users are mapped, another user's files can pass for Debar's own.** This touches only a Debar that runs there as 65534 (`nobody`): [Which user Debar runs as](./serverless.md#which-user-debar-runs-as) says which files, and what to do. Its check of an image's owner has a limit of its own, wherever Debar runs: on Linux without Landlock, a program that stays running, scans confined and holds `CAP_FOWNER` refuses a newer image of its own user, and keeps the one it has. Let root own the image, or run it without `CAP_FOWNER`. [#1045](https://github.com/debar-security/debar/issues/1045)
