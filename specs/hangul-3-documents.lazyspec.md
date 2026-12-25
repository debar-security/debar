> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# HWP 3 documents

What a scan finds inside an HWP 3 document of the Hangul word processor, as a user of the supported signature format observes it.

## What An HWP 3 Document Holds Is Scanned As Objects Of Their Own

- An HWP 3 document starts with `HWP Document File V3.00`. After its headers lies its body, compressed as raw deflate data where the headers say so: the text in paragraphs, then the information blocks.
- Each picture, background picture and embedded OLE2 document among the blocks, the macro of each link, and the contents of a block of an unknown kind are objects one level below, in the order they lie. After them comes the body, inflated, up to the end of the blocks.
- A body whose compressed data is damaged, or that inflates to more than `limits.file-size`, is scanned as what inflates before that point, and nothing within it is an object of its own.

## Everything An HWP 3 Document Holds Is Scanned Or Named In Native Mode

- As extra content: the headers after the signature, the first information block, the data behind the special characters of the text, the presentation, table and press blocks, what follows the end of the blocks in the body, and what follows the body in the file, whose own blocks, such as the preview picture, are also objects of their own.
- Where the paragraphs or the blocks are not as the format says, the whole body is extra content, and the document names `damaged-structure`. So does one whose compressed data is damaged or cut short.
- The reference scanner reads a booking block as if it stated no length, and loses the blocks that follow it. Native mode reads on from there as the format states them, as extra content, and scans no byte behind the first booking twice: a block both readings reach is one object, and one they reach in part names `damaged-structure`.
- The document names `damaged-structure` too where a paragraph holds another number of characters than it states, where a special character is not closed by its own code, and where something other than zeros follows the last block that can be read, in the body or behind it.
- One changed byte never makes a part go missing with nothing named. A changed kind can still make a block one of another kind the format has, which is scanned as that kind is.

## An HWP 3 Document With A Password Is Named As Encrypted

- An HWP 3 document whose headers say it has a password, and with nothing detected, is `incomplete`, naming `encrypted-document`.

## Work On An HWP 3 Document Grows With The File, Whatever It Holds

- Scanning a document of twice the text, the blocks or the nested boxes takes about twice the work.
