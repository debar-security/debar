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

- Nothing is made in the spill directory until a spill file is first asked for, or the spill is set up ahead.
- It is made in the spill directory exclusively, under a name drawn at random, with mode 0700.
- It is made, and its lock file made and locked, under a name of its own before it takes its random name, so no directory under that name is ever without its lock.
- A lock file inside it is held locked for as long as the spill is in use.
- Every spill file is made in the directory it locked, through that directory's descriptor, even when another directory is put at its name.
- If it is removed while in use, the next spill file is made in a new one, under a new name.
- A directory of another user's, a link or a file put at its name before it is opened is left as it is, and another name is drawn.
- A random name already taken makes it draw another; nothing in the spill directory is removed to make it.

## A Spill Directory Another User Could Rearrange Is Refused

- The spill directory is used only if it is owned by the user Debar runs as or by the administrator.
- One that a group or other users may write is used only if its sticky bit is set, so that no other user can rename or remove what Debar makes in it.
- Its path is opened one component at a time, and a symbolic link or a parent step (`..`) anywhere in it is refused.
- A refused spill directory fails the spill's setup, naming it and why.

## Setting Up The Spill Removes Spill Directories Left By Ended Processes, And Nothing Else

- A spill directory whose lock no process holds, or which has no lock, is removed, with everything in it.
- A spill directory whose lock a live process holds is kept, whether it is still being made or in use.
- A spill directory whose lock file is removed or replaced while it is checked is kept and not counted as unchecked: another live process is removing or making it.
- Anything not named as a spill directory, not owned by this user, not of mode 0700, or reached through a symbolic link is kept.
- An entry it cannot check is kept and counted, and does not stop the spill being set up.
- A directory it cannot remove, or that is filled again while it is removed, is kept and named with why, and does not stop the spill being set up.

## A Spill File Leaves No Name In The Spill Directory

- While a scan's spill file is open, the private spill directory holds only its lock file.

## Spill Keys Are Locked In Memory And Kept Out Of Core Dumps

- Each scan's cipher is made once, from a key drawn onto a page of its own, and stays on that page.
- Those pages are locked, so they are never swapped, and excluded from core dumps.
- A page is locked when its scan first spills, and wiped and released when its scan gives it back, so a process holds locked pages only for the scans spilling at that moment.
