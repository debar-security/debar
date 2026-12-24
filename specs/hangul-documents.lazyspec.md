> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Hangul documents

What a scan finds inside an HWP 5 document of the Hangul word processor, as a user of the supported signature format observes it. An HWP 5 document is an OLE2 compound file whose `FileHeader` stream starts with `HWP Document File`; what `specs/ole2-documents.lazyspec.md` says of OLE2 documents holds for it too, except where a requirement here says otherwise.

## A Compressed HWP 5 Document's Streams Are Scanned As Their Inflated Bytes

- Where the header says the document is compressed and has no password, a stream whose name starts with `Bin`, `JScriptVersion`, `DefaultJScript`, `Section`, `ViewText` or `DocInfo`, in any case, holds raw deflate data: what it inflates to is the object, not the stream.
- Any other stream, and every stream of a document that is not compressed or has a password, is scanned as it is stored.
- A stream that is damaged or cut short is scanned as what inflates before the damage, and native mode names `damaged-structure`. One that inflates to nothing yields no object.

## An OLE2 Document Behind Its Size Is Scanned As An Object Of Its Own

- An HWP 5 document stores an embedded object as an OLE2 document behind four bytes that state its size. The bytes after those four are an object one level below, whatever size the four state, typed and opened as any OLE2 document.

## No Stream Of An HWP 5 Document Goes Unscanned In Native Mode

- What the reference scanner leaves compressed is scanned inflated as well, as extra content (`extra-content`): a stream of another name, such as an entry of the document history, and every stream where the header is damaged or missing, does not say that the document is compressed, or lies beside a stream that makes the reference scanner read the document as one of Word, PowerPoint or Excel.
- Bytes after a stream's compressed data are scanned as extra content, and so is the whole stream as it is stored.
- A stream that inflates only in part is scanned as what inflates before the damage, whatever its name and the header say. Where that is 256 compressed bytes or more, it names `damaged-structure`.
- A whole stream is scanned to its last byte, also where the reference scanner stops before it.
- Four bytes and then zlib data, the form other OLE2 documents hold, are inflated too.
- A comparison report holds what the reference scanner scans; `debar comparison-report --unproved-extra-content` adds the rest.

## What An HWP 5 Document Keeps Uncompressed Is No Damage

- A stream of an embedded item is scanned as it is stored, and as what it inflates to where it inflates, whatever the document's list says of it.
- One that the list says is never compressed, or that starts as a picture or an OLE2 document, names nothing where it does not inflate. The list says so of an item only where the document's folders hold one list and none of its entries, up to the first record that is no part of a list, says otherwise.
- A stream of an embedded item that does neither, in a compressed document, and does not inflate names `damaged-structure`.

## The Streams Of A Distribution Copy Are Scanned Deciphered In Native Mode

- A distribution copy enciphers its body text and scripts with a key that lies in front of each. Native mode scans what each deciphers to, inflated where it is compressed, as extra content.
- Bytes after the compressed data are scanned as they are deciphered.
- A deciphered stream that does not inflate, in a compressed document, names `damaged-structure`.

## An HWP 5 Document That Needs A Password Or A Licence Is Named As Encrypted

- A document whose header says it has a password, or is protected by rights management or a certificate, and with nothing detected, is `incomplete`, naming `encrypted-document`.

## Work On An HWP 5 Document Grows With The File, Whatever It Holds

- Scanning a document of twice the streams, or of streams that inflate to twice the bytes, takes about twice the work.
