> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scanned file changes

What a scan reports when the file it scans is not what it stated when it was opened: it changes while it is scanned, or holds more than its size. Proved with a test-only file that reports so after a chosen read, the way the input gate reports it.

## A File That Changes During Its Scan Fails The Scan, Never Trusted Or Clean

- The input gate records a regular file's size, modification time, change time, device and inode when it opens it, and checks them again before any trust is granted, by hash or by signature, and when the scan ends.
- A file whose state differs at either check fails its scan with `changed-while-scanned`, whichever read the change came after, a file that grew among them.
- When the scan ends, each part of the file a listed hash trusted is read again, and a digest that differs fails the scan with `changed-while-scanned`, though the file's state is unchanged.
- A change seen after another failure is the failure reported when nothing was detected.
- Its verdict is never trusted and never nothing found.
- A detection the scan made and did not trust before the change, or before the file's state could not be read, is still reported.

## A File That Gives A Byte Past The Size It Stated Fails The Scan, Never Trusted Or Clean

- Before any trust is granted, by hash or by signature, and when the scan ends, the input gate has read one byte at the size a regular file stated when it was opened.
- A file that gives a byte there, its state unchanged, fails its scan with `longer-than-stated`, whatever its size, and one whose end cannot be read fails it with `unreadable`.
- Its verdict is never trusted and never nothing found.
- A detection the scan made and did not trust is still reported.
