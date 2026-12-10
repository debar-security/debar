> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Signature programs

What a scan reports for the signature programs its image holds: the code a signature runs when its trigger matches.

## A Triggered Signature Program That Does Not Run Leaves The File Incomplete, Naming The Program

- A file with no detection on which a logical signature that triggers a signature program matches, and the program does not run, is `incomplete`, never `clean`.
- Its result names the program in a `not-scanned` finding, with `what` `signature-program`, `program` the program's identifier and `cause` `not-built`; a text result names it as `signature-program` followed by the identifier.
- A program whose trigger matches more than once in a file is named once.
- A hook program is named the same way when its trigger matches on an object of its hook's kind.
- A program proven inert is not named when its trigger matches.
- A file on which no program's trigger matches, and that holds no object of the kind a hook program with no trigger reaches, leaves no such finding, and so does a matched logical signature of a hook program on an object that is not of its hook's kind.

## A Hook Program With No Trigger Leaves Every Object Of Its Hook's Kind Incomplete, Naming The Program, Unless It Is Inert

- A file with no detection holding an object of a hook program's kind, where the program has no trigger and does not run, is `incomplete`, never `clean`.
- Its result names the program in a `not-scanned` finding, as a triggered program that does not run is named.
- A program is inert when every path through it, with the fixed answers Debar gives a program folded in, ends without a detection name, new content, a flag change or a stop. An inert program is never named.
- An object typed as the hook's kind counts as one even when its full scan retypes it.
- A file holding no object of the program's kind leaves no such finding.
