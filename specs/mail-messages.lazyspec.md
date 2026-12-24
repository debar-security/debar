> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Mail messages

What a scan finds inside a mail message (a file typed as mail or as MHTML, or a mailbox of such messages), as a user of the supported signature format observes it.

## A Mail Message's Parts Are Scanned As Objects Of Their Own

- Each part of a multipart message, at any depth of nested multipart sections up to the limit below, is an object one level below the message, typed from its bytes.
- A message with no multipart section is one object below it: its body.
- A detection in a part is reported on the part.

## A Mail Part Is Scanned As Its Decoded Bytes

- A part sent in base64 or quoted-printable is the bytes those decode to.
- A part sent unencoded is its lines, each ended by one line feed, whatever line end the message used.
- A part with a filename and no transfer encoding but 7bit is scanned twice: as written, and as its lines decoded as base64.

## A Message Attached To A Message Is Scanned As A Message Of Its Own

- A `message/rfc822` part whose body names a transfer encoding other than 7bit is an object typed as mail, and its own parts are objects below it.

## A Message Without A Content Header Or Sender Yields No Parts

- A message whose headers hold no `Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition`, `From`, `Received` or `De` header is matched on its own bytes only.

## Each Message Of A Mailbox Is Opened

- In a file starting `From `, a line starting `From ` after an empty line starts a new message, and each message's parts are objects below the file.

## A Uuencoded Block In A Message Body Is Scanned As Its Decoded Bytes

- A body line `begin` followed by a three-digit mode and a name starts a uuencoded block, which is an object of its decoded bytes, and is left out of the body's own object.

## A Bounced Message In A Message's Text Is Scanned As An Object Of Its Own

- In the text of a message with no content type, or of type text/plain, a line of 6 to 71 bytes typed as mail starts a bounced message when the header below it names a content type other than plain text and a later content-type line names one other than multipart, attached message or plain text.
- The bounced message runs to the next line typed as mail after its own header, or to the end of the text.
- When a bounced message ended at a line typed as mail, the first non-empty line below its header starts the next bounced message, whether or not that line is typed as mail.
- It is an object typed from its bytes: the line `Received: by clamd (bounce)`, then its lines, each ended by one line feed, and by two for a quoted-printable line that decodes to different bytes and ends in a line feed.

## Text Found To Be Mail Is Matched As Mail

- Text retyped as mail while its own bytes are matched has its parts scanned, and its bytes are matched against signatures for mail.

## A Message The Databases Do Not Type As Mail Has Its Parts Scanned As Extra Content

- An object the databases type as anything but mail or MHTML is a message by its header: the lines from its first line that is not empty, after a byte order mark if it has one, to the next empty line.
- The header is a message's when it states a content type of `multipart/` or `message/` or a transfer encoding that changes what is written, such as `base64`, or when it names a `From` beside a `To`, `Cc`, `Subject`, `Date`, `Received` or `Message-ID`, in any letter case and whatever fields come first.
- A field's name holds no space, quotation mark or control character. A line that is no field and continues none ends the search, unless a field above it is one of these, a content header or `MIME-Version`. Text, source code and logs without such a header have no parts.
- Its parts are the objects they would be in a mail message, but for text as it is written, one level below it, scanned as extra content (`specs/extra-content.lazyspec.md`).
- Its type stays the one the databases give it, in every result and for every signature, and its own bytes are not matched as mail.

## Outside Mail Only Encoded Content And Parts That Are Found Are Opened

- In an object not typed as mail, a header is not enough to open anything: something is opened only where encoded content or a part is found.
- Encoded content is a body written in the encoding its header names, a uuencoded block, and what follows a line further down that names an encoding it is written in.
- An encoding is named by the first word of its field, without comments, quotation marks or what follows a separator, as mail readers know it: `"BASE64"; words` names base64. An unknown word names none and takes nothing from another field that names one. Of several known ones, each is decoded that the body is written in.
- A body is written in base64 when its letters are, whatever a decoder passes over stands between or before them; in quoted-printable when it holds an escape; in yEnc from the line that begins it. A body that is not is a text, and is not handed on.
- A part is found where a line of a `multipart` body is the boundary its header states, and is then an object of its own, encoded or not, whatever the subtype, its place or its disposition. A boundary that is empty or only dashes states none.
- A message attached to such an object, and one in its text, is opened under the same rule, however deep it lies.
- So a table, a list of requests or records, or a note that states a sender, a content type or an encoding, holds no part, and nesting them reaches no limit, however long it is and however often it repeats them.

## MIME Parts Nested More Than 64 Deep Are Not Opened, Whatever The Recursion Limit

- With the recursion limit above 64, a part inside 64 multipart bodies nested in the message's own is scanned, and one a level deeper is not, the recursion limit reported as reached.
