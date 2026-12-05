> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# The spill

What Debar writes to disk when a scan's produced bytes do not fit in memory, and how it keeps them private.

## Bytes Spilled To Disk Are Sealed, And No Plain Byte Of Them Is Written

- Each 4 KiB page of a spilled chunk is sealed on its own with AES-256-GCM, under a key drawn for the scan that is never written.
- The spill file holds the pages' ciphertext and tags, and none of the bytes spilled.

## A Spilled Page Changed On Disk, Or Read For Another Place, Never Opens

- A page whose ciphertext or tag was changed by any byte does not open.
- A page read as another chunk's, another page's, another length or for other content than the one it was sealed for does not open.
- A spill file shortened beneath a page is reported unreadable.
- A page that does not open gives none of its bytes.

## A Spilled Page Opens Only With Its Chunk's Last Seal

- Sealing a chunk again gives a new seal; its page opens only with the newest one.
- An older ciphertext of the same chunk written back over its slot does not open.
- Another slot's ciphertext written over a slot does not open.

## The Private Spill Directory Is Made Under A Random Name, For This User Alone, And Locked While In Use

- It is made in the spill directory exclusively, under a name drawn at random, with mode 0700.
- A lock file inside it is held locked for as long as the spill is in use.

## Setting Up The Spill Removes Spill Directories Left By Ended Processes, And Nothing Else

- A spill directory whose lock no process holds, or which has no lock, is removed.
- A spill directory whose lock a live process holds is kept.
- Anything not named as a spill directory, not owned by this user, not of mode 0700, or reached through a symbolic link is kept.

## A Spill File Leaves No Name In The Spill Directory

- While a scan's spill file is open, the private spill directory holds only its lock file.

## Spill Keys Are Locked In Memory And Kept Out Of Core Dumps

- The pages holding spill keys are locked, so they are never swapped, and excluded from core dumps.
