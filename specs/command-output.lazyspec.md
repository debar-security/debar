> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Command output

What Debar's programs say of themselves, and what they do when their messages, their results or their output files cannot be written.

## Debar's Programs Print Their Version

- `debar --version` and `debar-compiler --version` print one line on standard output, the program's name and its version, and exit 0.
- `debar --help` and `debar-compiler --help` print what the program takes, `--version` among it, on standard output, and exit 0. `debar -h` and `debar help` print the same as `debar --help`.
- `debar` without a command says the same on standard error, and exits 2.
- So does `debar` with a command it does not have, after a line that names it.

## A Message That Cannot Be Written Changes No Result And No Exit Code

- With standard error closed, or a pipe its reader has closed, `debar scan`, `debar settings` and `debar-compiler` write the same results and exit with the same code as with it open.
- This holds for a warning given before the first file is scanned, for a refusal and for the message that the results cannot be written.

## A Command That Cannot Write Its Results To Standard Output Exits 5

- `debar settings`, its `--help` and those of `debar scan` and `debar update`, `debar measure-scan` and `debar matched-content` exit 5, as do `--version` and `--help` of `debar` and `debar-compiler`, saying so on standard error, when standard output is a pipe its reader has closed or is open only for reading.
- `debar scan` does so too, but for a detection, which exits 1.

## An Output Path That Is Not A Regular File Is Refused, And Left As It Was

- `debar-compiler --image` and `--account`, and the REPORT of `debar comparison-report`, naming a device, a FIFO, a folder or a symbolic link, are refused naming the path.
- A symbolic link is refused whatever it leads to, a regular file or nothing included, and the message says to name the file itself.
- The path, and what a link there leads to, are left as they were, and no unfinished or other output is left beside it.
- A regular file there is replaced whole.
