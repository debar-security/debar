# Known limits

Weaknesses of Debar that are known, open, and kept for after the first release: what each means for you, and what you can do. Each links its issue, and leaves this page when the issue closes. Kinds of file Debar does not open yet are in [What Debar does not scan](./not-scanned/README.md).

Please report a weakness that is not here privately, as [SECURITY.md](../SECURITY.md) says.

## Scanning

**A web page built for it can keep one scan busy for minutes.** Searching the style text of a page takes far longer than its size suggests when the text is written for that. `limits.scan-work` still ends the scan, and the file is then reported as not wholly scanned, never as clean. If anyone can send you files, lower `limits.scan-work` to what you can wait for. [#930](https://github.com/debar-security/debar/issues/930)

**The part of a trusted Windows program that its signature does not cover is not matched by every signature.** Before a program is trusted by its signature, the table that holds the signature is scanned as an object of no particular kind. Signatures written only for Windows programs, or for a set place in one, do not match there. Windows runs none of those bytes. To have every program matched whole, set `matching.certificate-trust` to `false`: then no program is trusted by its signature. [#1027](https://github.com/debar-security/debar/issues/1027)

**Two limits stated in certificates are not read when a program is trusted.** Debar does not read how long a chain an authority may sign for. It also lets a signer whose certificate states no purpose, or both, stamp its own signature with a time. The first helps only someone who holds an authority certificate that should not have been issued, the second only the holder of a signer's key. If that matters to you, set `matching.certificate-trust` to `false`. [#1028](https://github.com/debar-security/debar/issues/1028)

**The memory for judging a program's signature is not counted exactly.** A small part of it is not counted against `memory.produced-bytes`. With that setting very low, a scan can also name it as a limit reached for a program that could never have been trusted. Keep the default, or leave some room above it. A program whose signature Debar cannot judge is scanned like any other. [#248](https://github.com/debar-security/debar/issues/248)

## Databases and updates

**A database's signature is read less strictly than established libraries read it.** The checks take a few encodings those libraries refuse. No forged signature was accepted: the digest and the trusted keys are checked in full. There is nothing to do. [#1029](https://github.com/debar-security/debar/issues/1029)

**An update says and bounds less than it could.** No forged or older database is accepted in any of these cases. [#1033](https://github.com/debar-security/debar/issues/1033)

- It does not say by which of a database's two forms of signature it was verified, and you cannot ask for the newer one.
- A mirror reached over plain HTTP can send a request on to another host, at most three times. No answer goes back to the mirror. Name mirrors by `https://`.
- Only the update folder itself is checked for who may write it, not the folders above it. Another user who may write above it can stop updates, and the refusal names the wrong folder. Put it under folders that only root or Debar's own user can write.
- `debar-compiler --databases` compiles a folder that lacks some of the publisher's databases without saying so. Use `debar update --from`, which refuses one.

## The compiled image

**An image damaged on disk can lose a signature without a word.** A scanner does not compare the image with its checksums when it opens it. It takes a fault of the disk, or someone with the operator's rights. `debar update` does compare them, each time it runs, and replaces a damaged image, so run it regularly, and after any fault of the disk. [#1046](https://github.com/debar-security/debar/issues/1046)

**A scanner does not check who may write the folder an image is in.** Someone who may can put an older image of the same owner back. Let only root or the user who runs `debar update` write that folder. [#1046](https://github.com/debar-security/debar/issues/1046) (Its third point, about a listening socket handed to Debar, touches no program of this release.)

## Containers

**Where users are mapped, another user's files can pass for Debar's own.** In a user namespace, as containers without root on the host use, or behind a mount that maps users, every user without a number there is shown as the same one, usually 65534 (`nobody`). If Debar runs as that user, it takes what those users own, such as a spill directory, a socket or an update folder, for its own. Run Debar there as a user with a number of its own. [#1045](https://github.com/debar-security/debar/issues/1045)
