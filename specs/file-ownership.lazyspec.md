> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Whose a file is

How Debar tells who owns a file, wherever what it does with the file rests on that.

## A User Without A Number In The User Namespace Is Never Taken For The User Debar Runs As Or The Administrator

- A user namespace shows every user it has no number for under one number, usually 65534. An owner shown under it is taken for the user Debar runs as only where the kernel confirms it, and never for the administrator otherwise.
- So Debar running as that user refuses another such user's image, spill directory, socket directory, update folder or credentials file, and says that the owner cannot be told from its own user.
- It uses files that truly are its own, of every one of these kinds, whatever its umask.
- It sends a descriptor to a socket answered under that number only if it alone may make names in the socket's directory.
- In a shared folder written only by the updater, an image and a folder both shown under that number are refused as having two owners, unless both are truly Debar's own.
- The right to act as any file's owner (`CAP_FOWNER`) changes none of this.
- Where the system does not tell which number that is, a file shown under the number of the user Debar runs as is judged the same way, and no message calls that number the shared one.
- A user shown under any other number is that user, inside a user namespace and outside one.
