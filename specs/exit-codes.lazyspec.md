> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Exit codes

What each command's exit code means, and where a user reads it.

## debar exit-codes Lists What Each Exit Code Of Each Command Means

- `debar exit-codes` lists each exit code of `debar scan`, `debar update`, `debar settings` and `debar exit-codes` with what it means; `--format json` prints the same as one JSON object.
- Each command's `--help` ends with that command's list.
- No command lists one code twice.
- Each command exits 4 when its options or settings are refused, and lists 4 so.
- Each command exits 5 when what it writes to standard output cannot be written, and lists 5 so.
