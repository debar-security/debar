> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scanned file changes

What a scan reports when the file it scans changes while it is scanned. Proved with a test-only file that reports a change after a chosen read, the way the input gate reports one.

## A File That Changes During Its Scan Fails The Scan, Never Trusted Or Clean

- The input gate records a regular file's size, modification time, change time, device and inode when it opens it, and checks them again before any trust is granted, by hash or by signature, and when the scan ends.
- A file whose state differs at either check fails its scan with `changed-while-scanned`, whichever read the change came after.
- Its verdict is never trusted and never nothing found.
- A detection the scan made and did not trust before the change is still reported.
