> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Confinement

What `debar scan` can still do once it has mapped its image, and what it does where the system cannot confine it.

## A Confined Scan Starts No Program, Opens No Socket And Reaches No File But Those It Was Given

- Starting a program is refused.
- Opening a TCP, UDP or Unix socket, or connecting one, is refused.
- A descriptor inherited beyond the standard streams is closed before the scan starts.
- A path `/dev/fd/N` is scanned only when its descriptor is a regular file opened only for reading; any other, a pipe among them, is refused, naming the path.
- A newer image that would need a copy into `image.copy-directory` is not taken, and the image in use stays in use.
- The image's directory and the paths named are read, and never written, truncated or replaced.
- Files are made and removed only in the scan's own private directory in `spill.directory`.
- Any other file in `spill.directory`, and anything in `image.copy-directory`, is neither read, written nor removed.
- Reading or writing any other file is refused.
- A thread the scan starts is confined the same way.
- This holds on Linux on amd64 and arm64, with every version of the filesystem rules the kernel offers.

## debar scan Runs Confined Where The System Can Confine It

- Each result's `confinement` is `confined`.
- A scan that spills into `spill.directory` gets the same detections confined.

## debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off

- `confinement.required` is on by default.
- With it on, `debar scan` exits 4 without scanning, naming what the system lacks and `confinement.required`.
- A system that cannot close the descriptors `debar scan` inherited is one that cannot confine it.
- A scan whose image's directory or a directory named holds `spill.directory` or `image.copy-directory` is not confined, and the refusal names both.
- With it off, `debar scan` scans, writes a log line naming what the system lacks, and each result's `confinement` is `unconfined`.
