> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Pattern detection

What a scan reports for a file holding the bytes an extended signature describes.

## A File Holding An Extended Signature's Body Where Its Offset Allows Is Detected Under The Signature's Name

- A body with offset `*` is detected wherever it starts.
- A body with offset `n` is detected only when it starts at byte `n`; with `n,m`, when it starts anywhere from `n` to `n+m`.
- A body with offset `EOF-n` is detected only when it starts `n` bytes before the end of the file.
- Wildcards, gaps and alternatives in the body match as the signature format defines them.
- One of the alternatives may hold no bytes, as in `616263(64|)65`: where they stand behind the fixed bytes their part is found by, the body is detected with the bytes of another and without any, inside other alternatives too. Before those fixed bytes, as in `6162(63|)646566`, they ask for the bytes of another.
- Alternatives none of which holds a byte, as in `616263(|)65`, are met by nothing.
- The fixed bytes a part is found by are the first three that stand together in it or, where no three do, the longest run of them, the last of those equally long.
- Bytes that begin with two zero bytes are passed over for later ones, but for a part that begins with them and a third that is not zero. Where such a run is the longest, the first run of two other bytes before it is taken, if there is one. With the modifier `i` of a logical signature, zero bytes are as any others.
- The verdict is a strong indicator.

## A Boundary Class At The Edge Of A Part Of A Body Is Tested Beside That Part

- `(B)`, `(L)` or `(W)` as the first element of a part asks that the byte before the part is a word boundary, ends a line or is no letter or digit; as the last element, that the bytes after the part are. `!` before one at the end of a part asks that they are not. `!` before one at the start of a part makes it a byte of that part, matched where the byte is none of the class.
- The bytes tested belong to no part: they count in the distance to the next part, and the next part may begin with them.
- Beside a lone byte at a distance, `aa[n-m]`, the class is tested beside the rest of the part, not beside the lone byte.

## A Body Is Detected Wherever It Lies In A Large File

- A body spanning a 128 KiB boundary of the file is detected.
- A body whose parts lie hundreds of kilobytes apart is detected.

## A Signature For One Kind Of Object Is Not Reported On Another Kind

- An extended signature for one kind of object, such as executables or web pages, is detected in a file of that kind.
- The same bytes in a file of another kind are not detected under it.

## A Body Whose Parts Are A Bounded Distance Apart Is Detected From Every Occurrence Of A Part In Reach

- A body of two parts a bounded distance apart is detected when any occurrence of its first part stands at that distance before the second, however many occurrences too close to the second follow it.
- An occurrence counts with each length its alternatives let it have, and, when the body's offset is a range, at each place in that range.
- The body is not detected when no occurrence of its first part stands at that distance.

## A Lone Byte At A Distance Beside A Part Is Outside The Part

- A byte joined to the start or the end of a part by a distance `[n-m]` is found when `n` to `m` bytes lie between it and the rest of the part.
- The distance to the part before or after, and the offset of the body, are measured from the rest of the part, not from that byte.

## Every Body In A File Is Detected However Many Signatures Share Its Anchor

- A file in which each occurrence of one anchor brings more candidates than one matching pass holds, the anchor of 70,000 signatures, is detected under every signature whose body it holds.
- That holds for a body at the position that fills a pass, a body at the position after it, a body past many full passes at the end of the file, and a body of two parts whose second part lies past a full pass.
- The names detected are those an image holding only the signatures whose bodies the file holds detects in the same file.
