> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Streamed input

What `debar scan -` does with an object streamed on its standard input, announced with `--stdin-length` or not.

## debar scan - Scans Standard Input As One File Named stdin

- The bytes on standard input get the verdict, detections and findings they get as a file under the same settings, in one record whose `path` is `stdin`.
- `debar scan -` exits as `debar scan` does for that file.
- A stream longer than `limits.file-size` gets the result a file of that length gets.
- A stream longer than 16 MiB within `limits.file-size` gets an error record of kind `stream-too-large`, not retryable, with no verdict, and `debar scan -` exits 3.
- `-` beside another path or given twice, and `--stdin-length` without `-`, are refused, exiting 4 with no result written.

## A Stream Announced With --stdin-length Is Scanned As Exactly That Many Bytes

- With `--stdin-length` BYTES, the first BYTES bytes of standard input are the file scanned, and no byte after them is scanned.

## A Stream That Ends Before Its Announced Length Gets An Error Record Of Kind stream-cut-short, And Is Never Clean

- A stream that ends before the length `--stdin-length` announced gets an error record of kind `stream-cut-short`, not retryable, with no verdict, and `debar scan -` exits 3.

## A Stream Announced Past What Is Scanned Is Answered Before Any Byte Is Read

- A stream announced longer than `limits.file-size` gets the result a file of that length gets, without reading standard input.
- A stream announced longer than 16 MiB within `limits.file-size` gets an error record of kind `stream-too-large` without reading standard input.
