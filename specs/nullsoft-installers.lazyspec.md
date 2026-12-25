> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# NSIS installers

What a scan finds inside an installer made with NSIS, the Nullsoft Scriptable Install System, as a user of the supported signature format observes it. Such an installer is a Windows program with a header behind it, a block that holds the installer's script, and the files it installs.

## The Files In An NSIS Installer Are Scanned As Objects Of Their Own

- Each file the installer carries is one object, one level below the installer, in the order they lie in it. A detection in it is reported on it.
- This holds whether each file is compressed by itself or all of them as one, and for each of the compressions NSIS writes: zlib, bzip2 and LZMA, and a file stored as it is.
- A file of five bytes or fewer is no object.

## The Script Of An NSIS Installer Is Matched As Raw Data And As An Object Of Its Own

- It is the first object of the installer, matched as it lies unpacked, without its type being worked out. As such it counts towards neither the most files nor the most bytes a scan takes.
- In native mode it is scanned as an ordinary object as well, as extra content.

## What Else An NSIS Installer Holds Is Scanned In Native Mode As Extra Content

- That is each file compressed by LZMA behind NSIS's filter for x86 programs, or with a dictionary that is neither the usual 8 MiB nor a multiple of 16 MiB, and files that end within the last bytes of data compressed as one.
- Where zlib data is stored and not compressed, versions of NSIS write it in two ways, and each file is scanned as both read it.
- A comparison report leaves all of it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## An NSIS Installer That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named

- A file whose data breaks off or is damaged is scanned as far as it unpacks, and the files behind it are scanned where each file is compressed by itself.
- The installer names `damaged-structure`, and is not wholly scanned.
- The mark of an NSIS installer among bytes that hold none, as in the table of signatures of another program, names nothing.

## An NSIS Installer Is Not Opened Where The Signature Databases Switch Its Reading Off

- The installer then names `nsis-installer`, so with nothing detected it is not wholly scanned.
