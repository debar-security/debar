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
- Signalling another process, directly or through a descriptor's owner, and locking or leasing a file, is refused.
- A descriptor inherited beyond the standard streams is closed before the scan starts.
- Standard input that is a regular file opened for reading and writing is reopened for reading only, at the same offset, before the scan starts; one opened for writing only is replaced by an empty input; otherwise the standard streams are passed through as given, unchecked.
- Starting again to close descriptors leaves the program's name and arguments as given, and writes nothing to standard error twice.
- A path `/dev/fd/N` or `/proc/self/fd/N` names descriptor N however many slashes separate its parts.
- A descriptor named by `--settings-file` or `--image` stays open into the scan, as a path named does, and is likewise taken only when it is a regular file opened only for reading.
- A path `/dev/fd/N` is scanned only when its descriptor is a regular file opened only for reading; any other, a pipe among them, is refused, naming the path, whether or not `confinement.required` is on.
- A newer image that would need a copy into `image.copy-directory` is not taken, and the image in use stays in use.
- A newer image refused because the image path is a symbolic link into another directory is reported naming the link and its target.
- The scan's own private directory in `spill.directory`, met by the walk at any `walk.depth`, is not walked and gets a `skipped` record with the `reason` `own-spill-directory`, or `excluded` where `walk.exclude` matches its path.
- Where `spill.directory` and `image.copy-directory` are one directory, as they are by default, the rules for `spill.directory` hold for it.
- Reads reach only the image's directory, the paths named and everything beneath them, including a spill or copy directory that lies beneath a path named.
- The image's directory is the one the image was mapped from; a directory put at its path afterwards is not reached.
- Writing, making and removing files reach only the scan's own private directory in `spill.directory`; truncating and renaming are refused everywhere.
- Anything else in `spill.directory`, and anything in `image.copy-directory`, is never written, made, renamed or removed, and is read only where it lies beneath a path named.
- Reading or writing any other file is refused.
- Reading where a symbolic link points is refused.
- A path's metadata (whether it exists, its kind, size, owner, permissions and times) stays readable anywhere, as no filter the system offers governs it; it holds none of a file's content, so no detection depends on it, and nothing beyond it is reached.
- Standard output and standard error stay writable, as the results and messages go there; nothing `debar scan` writes to them carries a character a terminal acts on.
- A thread the scan starts is confined the same way.
- This holds on Linux on amd64 and arm64, with every version of the filesystem rules the kernel offers.

## debar scan Runs Confined Where The System Can Confine It

- Each result's `confinement` is `confined`.
- A scan that spills into `spill.directory` gets the same detections confined.

## debar scan Refuses To Start Where The System Cannot Confine It, Unless confinement.required Is Off

- `confinement.required` is on by default.
- With it on, `debar scan` exits 4 without scanning, naming what the system lacks and `confinement.required`.
- A system that cannot close the descriptors `debar scan` inherited is one that cannot confine it.
- `debar scan` starts itself again at most once to close them; a descriptor still open after that, such as one a preloaded library opens at every start, is one it cannot close.
- It starts itself again only as the program running; where another program started it, such as a dynamic loader, it starts nothing and the descriptors are ones it cannot close.
- With it off, `debar scan` scans, writes a log line naming what the system lacks, and each result's `confinement` is `unconfined`.

## A Result's confinement Is The Outcome Of Its Process's Latest Confinement

- A confinement attempted after an earlier one in the same process, such as a scanner confining after a compile, sets what each later result reports.
- An attempt that fails, even part-way with some of its filters in force, is reported `unconfined`.
