# PDF streams filtered by /Crypt

- **What**: In an encrypted PDF that opens with an empty password, what a stream with a `/Crypt` filter holds where its crypt filter has no method Debar knows, or stands past the 32 crypt filters Debar holds of an encryption's list, or where the PDF lies inside another file and what is needed to decipher it takes more than 1 MiB; and the objects of an object stream with such a filter where only the format's own reading of it deciphers it.
- **What Debar does instead**: The stream is scanned as stored and with its `/Crypt` filters passed over. Native mode names `not-built` for a stream whose `/Crypt` filter names any but `Identity`, also for one it deciphers, since programs differ in what they make of such a filter (`specs/pdf-documents.lazyspec.md`, "A PDF Stream Is Also Deciphered By The Crypt Filters It Names, After All Else Is Scanned").
- **Why**: Not built yet (#756).
- **Status**: Not yet, #756.
