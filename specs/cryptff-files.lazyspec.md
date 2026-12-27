> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# CryptFF files

What a scan finds in a CryptFF file, as a user of the supported signature format observes it. Such a file has a 16-byte header, of which the first eight bytes are its mark, and then another file with every bit inverted.

## What A CryptFF File Holds Is Scanned As One Object

- The bytes behind the header, each inverted, are one object one level below the file, typed from its bytes, and a detection in it is reported on it.
- What that object holds is scanned in turn, within `limits.depth`.

## A CryptFF File Is Named Though What It Holds Is Scanned

- Every CryptFF file names `cryptff-file` with the cause `not-built`, beside any detection in what it holds. With nothing detected it is `incomplete`.

## A CryptFF File Cut Within Its Header Is Named As Damaged

- A file with the mark and fewer than 16 bytes names `damaged-structure`. One that ends with its header holds nothing and does not name it.
