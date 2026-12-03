> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Scan results

What `debar scan --image IMAGE PATH...` writes for each file it scans, and how it ends.

## debar scan Writes One Result Per File As That File Finishes

- Each regular file named, and each regular file under a directory named, gets one result.
- A result is written, and reaches whoever reads the output, as soon as its file is scanned, before the next file is opened when `threads.scans` is 1.
- With `output.format` `json-lines`, or `auto` when standard output is not a terminal, each result is one line holding one JSON object.
- With `output.format` `text`, each result is one line starting with the file's path.

## A Result Names The File, Its Verdict, Its Detections, Its Findings, The Image And The Settings

- `path` is the file's path as it was reached.
- `verdict` is `clean`, `detected` or `incomplete`.
- `detections` lists each detection's `name`.
- `findings` lists each part not scanned as `not-scanned`, naming the `limit` reached and, where one bounds it, the `setting`.
- `image` identifies the compiled image, and `settings` is a digest of the effective settings that can change a result; output and thread settings leave it unchanged.

## A File Is Clean, Detected Or Incomplete, And Detected Wins

- A file with a detection is `detected`, and its result still names each part not scanned.
- A file with no detection and a part not scanned is `incomplete`, never `clean`.
- A file larger than `limits.file-size` is `incomplete`, naming `limits.file-size`.
- A file whose hash is listed as a false positive is `clean`.

## A File That Cannot Be Scanned Gets An Error Record, Never A Verdict

- A path that cannot be opened gets a record with its `path` and an `error` holding its `kind`, a `message` and whether it is `retryable`, and no `verdict`.
- The other paths are still scanned.

## debar scan Exits With The Worst Outcome Of Its Files

- 0 when every file is clean, 1 when any is detected, 2 when any is incomplete and none detected.
- 3 when any file gets an error record, whatever the others are.
- 4, writing no result, for an option it cannot read, a setting refused, no path given, or an image it cannot use.

## A Name In A Result Cannot End It, Forge Another Or Reach A Terminal

- A line break, a control character or a character that reorders text, in a path or an error, is written escaped, in both output formats.
- A path that is not UTF-8 text is written with its bytes as `path_bytes`, in hexadecimal, beside the readable `path`.

## A Walk Follows A Link Only When It Is Named

- A symbolic link named on the command line is followed.
- A symbolic link met inside a directory is never followed, to a file or to a directory.
- Inside a directory, only regular files and directories are opened.

## walk.depth Bounds How Deep A Walk Goes

- A directory more than `walk.depth` levels below the path named is not walked, and gets an error record naming `walk.depth`.
- `walk.depth` takes no `unbounded`.

## debar scan Gives Each File The Same Result At Any threads.scans

- The set of results for the same paths is the same with `threads.scans` at 1 and at 4.
- `threads.scans` takes `auto`, the cores this process may use, or a count of at least 1.
