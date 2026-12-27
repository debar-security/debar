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

- It is matched as it lies unpacked, as raw data of the installer and before its files, without its type being worked out. As such it counts towards neither the most files nor the most bytes a scan takes.
- A comparison report does not list that raw data, and a detection in it is reported on the installer.
- In native mode it is scanned as an ordinary object as well, as extra content.

## What Else An NSIS Installer Holds Is Scanned In Native Mode As Extra Content

- That is each file compressed by LZMA behind NSIS's filter for x86 programs, or with a dictionary that is neither the usual 8 MiB nor a multiple of 16 MiB, and files that end within the last bytes of data compressed as one.
- Where zlib data is stored and not compressed, versions of NSIS write it in two ways, and each file is scanned as both read it.
- An installer that starts an object, but has the mark of another format behind its first header that makes the file types take the object for that format, is opened as an installer as well.
- A comparison report leaves all of it out unless given `--unproved-extra-content`, and a limit that leaves it out is named.

## A File Only The Script Of An NSIS Installer Leads To Is Scanned In Native Mode As Extra Content

- The script gives the place of each file it installs. Where none of the files taken one after another starts at such a place, the file there is an object of its own, once, however often the script names it.
- That finds a file inside another one, behind a length that leads astray, or, where each file is compressed by itself, behind the end the installer states.
- Every entry of the script that extracts a file counts, also one outside the list the script states, before it or out of step with it, as an installer runs those too. Where such an entry only looks like one, as other data can, what it leads to names no damage.
- An entry that extracts whatever follows the file extracted last is named `damaged-structure` where the script states it, or where a file only the script leads to comes before it.
- An installer that reads both as files compressed by themselves and as files compressed as one is scanned as both.
- Files laid over one another are scanned until they come to four times the bytes there are. The rest is left out, and the installer names `extra-content`.

## The Uninstaller An NSIS Installer Writes Is Scanned Whole In Native Mode As Extra Content

- An installer writes its uninstaller from the program it lies in, with a list of small changes, and puts data of its own behind it. The whole of it is one object, byte for byte what the installer writes.
- That holds too where the script gives no place for the changes but takes the file behind the one extracted last.
- The data by itself is an object as well, as it lies in the installer.
- One that does not fit the memory for extra content is left out, and the installer names `extra-content`. A program that lies uncompressed in the scanned file takes none of that memory where the changes and the data are not compressed either.

## An NSIS Installer That Is Cut Short Or Damaged Is Scanned As Far As It Is Read, And Named

- A file whose data breaks off or is damaged is scanned as far as it unpacks, and the files behind it are scanned where each file is compressed by itself.
- A comparison report holds of a file no more than the reference scanner hands on of it, which can be less than unpacks, or nothing. Where it is less, the file as far as it unpacks is extra content beside it.
- The installer names `damaged-structure`, and is not wholly scanned. It does so too where data compressed as one stops without saying that it ends, and where its first header sets a flag no installer sets.
- The mark of an NSIS installer inside a program that holds none, as in a table of signatures, names nothing. An object that is taken for an installer by itself and is none names `damaged-structure`, and so does an installer in a program whose first header states too few bytes to hold its data, where that data unpacks as an installer's.

## An NSIS Installer Is Not Opened Where The Signature Databases Switch Its Reading Off

- The installer then names `nsis-installer`, so with nothing detected it is not wholly scanned.
