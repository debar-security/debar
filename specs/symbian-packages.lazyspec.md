> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Symbian packages

What a scan finds in a Symbian installation package (a SIS file), as a user of the supported signature format observes it. A package of the older form has the number `0x10000419` in its bytes 8 to 11; a package of Symbian 9 starts with the bytes `7a 1a 20 10` and is made of fields.

## The Files Of A Symbian Package Of The Older Form Are Each Scanned As One Object

- Each file the package carries is one object one level below the package, typed from its bytes, whether it is compressed or stored.
- This holds for a package that is itself a member of an archive, and for a package a package carries.

## Files The Reference Scanner Leaves Unread Of A Symbian Package Are Scanned In Native Mode

- This holds for the files of a package of the first version, with a header of 68 bytes, and of a package made for several languages or with a file for each language, and for a file that comes after options.
- This holds for a package of either version that carries a file whose bytes show another kind's mark, such as a page, an archive or a program, so that the reference scanner takes the package for something else.
- What stands in place of a condition or of the capabilities a package asks for is scanned as well, unpacked where it is one whole compressed stream.
- Each is extra content, and a comparison report leaves it out unless given `--unproved-extra-content`.

## The Files Of A Symbian 9 Package Are Scanned In Native Mode

- The controller and each file, compressed or stored, is scanned, in every data unit and whether the lengths of the fields are short or long.
- This holds for a package that has the older form's number `0x10000419` for its own identifier.
- Each is extra content.

## Damage In A Symbian Package Is Named

- `damaged-structure` is named where a package is cut short, a compressed file is broken or a stated size does not hold, and where a table of languages, names or empty files holds bytes that are none.
- A package with one byte changed or cut anywhere is never reported clean unless both files were scanned.

## A File Of A Symbian Package Longer Than The Largest File Names That Limit

- `file-size` is named, and the scan is not wholly scanned.
- The other files of the package are still scanned.

## A Whole Symbian Package With Nothing Detected Is Clean

- This holds for both forms.
- A name that a package of the older form points at is taken for a name when it is text of up to 1 KiB; with another one the package is not reported clean, and names `damaged-structure`.
- With SIS files switched off in the database's configuration, the package is named `sis-file` and is not opened.
