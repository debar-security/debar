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

## An Image In The Style Of A Message's Text Is Scanned As A Part Of The Message

- The base64 data of each `url(data:…;base64,…)` in the `<style>` elements of a text whose links the signature format checks is scanned as an object the message itself holds, beside what the text's own part gives: whatever kind of text it says it is, whether or not it is read as a web page, and also where a database lists the hash of that text as a false positive.
- It is found with no monitored address in the databases.
- It is scanned where the text stands among the message's parts, so that the images of a text take no room in the scan's limits from a part before it.
- A text larger than the signature format's scanner checks, and an attached one, give their images only where they are web pages themselves.
- Where the databases switch the check of links off, or list the message's own hash, none is reported so.

## A Message Whose Text Has An Image In Its Style Left Unread Is Not Wholly Scanned

- Where the style of a message's text that is no web page holds a `data:` after data that is not decoded, the message is not wholly scanned, naming `web-page-style-after-undecodable-data`.
- So is one that holds a text whose reading stops at a `</style>` as a web page's can, naming `web-page-cut-short-at-a-style-end`.
- Where `memory.container-reading` has no room to read such a text again, it is not wholly scanned, naming that limit.

## A Message Attached To A Message Is Scanned As A Message Of Its Own

- A `message/rfc822` part whose body names a transfer encoding other than 7bit is an object typed as mail, and its own parts are objects below it.
- The parts of one whose body names none are scanned as extra content, as objects one level below the message it is attached to.
- One sent in base64 or quoted-printable is typed as mail whatever header it starts with.

## A Message Without A Content Header Or Sender Yields No Parts

- A message whose headers hold no `Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition`, `From`, `Received` or `De` header is matched on its own bytes only, except that a uuencoded or yEnc block in it is scanned as extra content.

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
- The first field's name holds no space, quotation mark or control character. A later one may hold a quotation mark or be empty, and a later line may begin with `From `. Carriage returns before a line feed, however many, end one line with it. A line that is no field and continues none ends the search, unless a field above it is one of these, a content header or `MIME-Version`. Text, source code and logs without such a header have no parts.
- Its parts are the objects they would be in a mail message, but for text as it is written, one level below it, scanned as extra content (`specs/extra-content.lazyspec.md`).
- Its type stays the one the databases give it, in every result and for every signature, and its own bytes are not matched as mail.

## Outside Mail Only Encoded Content And Parts That Are Found Are Opened

- In an object not typed as mail, a header is not enough to open anything: something is opened only where encoded content or a part is found.
- Encoded content is a body written in the encoding its header names, a uuencoded block, and what follows a line further down that names an encoding it is written in.
- An encoding is named by the first word of its field, without comments, quotation marks, characters that are not seen before it or what follows a separator, as mail readers know it: `"BASE64"; words` names base64. An unknown word names none and takes nothing from another field that names one. Of several known ones, each is decoded that the body is written in. Behind a part that was found, an encoding is named as in any mail message: `base64.` names base64 there.
- A body is written in base64 when its letters are, whatever a decoder passes over stands between or before them; in quoted-printable when it holds an escape; in yEnc from the line that begins it. A body that is not is a text, and is not handed on.
- A part is found where a line of a `multipart` body is the boundary its header states, and is then an object of its own, encoded or not, whatever the subtype, its place or its disposition. A boundary that is empty or only dashes states none. Mail readers cut a careless boundary each in its own way. So, before the first part of a stated `multipart` and after its last, a line that begins with two dashes starts a part whatever it names, when a content field stands below it before the next empty line. A parameter on a line of its own, such as `name=a`, belongs to the content type left open by a semicolon above it; below a stated encoding such a line begins the body. So is the body of a message attached as a part, and, where a line that is no field breaks off the header of a part, what follows the next empty line.
- In a file typed as mail, and in a message within text that is itself decoded from quoted-printable, a line of dashes also delimits parts, wherever a delimiter may stand, when it names the start of what the header writes for the boundary, up to a character that may end a word: `ab` for `"<ab>"` or `ab"`. Only dashes count as such a start for a boundary written without quotation marks, such as `----=_a`, and only above a content field.
- A line within a part or a text of such an object that states a content type or an encoding opens what it states, however many parts it stands in, and each of those is read whole beside it. Past the levels `limits.depth` allows, the part ends at the line and is named as a place that could be read in another way.
- So does such a line within a text whose header states quoted-printable, whether the text holds an escape or not. The text is decoded beside it, and a part that lies in both is scanned in each.
- What is decoded from such an object and announces a further encoded block is read as a mail message as well, unless it is itself opened by its type or its header.
- A message attached to such an object, and one in its text, is opened under the same rule, however deep it lies.
- What a header states to be an attached message, and is written in the base64 or quoted-printable it states, is read as one whatever its first line is. Where it is not a message by its own header, it is scanned as the file it is and, beside that, read as mail.
- A file a part states to be an attached message, and that is no message by its own header or by the type the databases give its first line, is scanned as the file it is, also where it is written in no encoding and its header does not state base64. Where its first lines read as a header, or a single line above a field does not, it is read as a message beside that, and what follows from that line on is scanned too.
- What is opened in such an object is read as mail readers read it. A place that could be read in another way is named, and leaves the object `incomplete`, only where something else in the object shows it to be mail: a body written in the encoding its header names, or a part where a line is the boundary its header states. It is named then whether it stands before that or after it.
- A part of it that the databases type as mail is read as any mail message, and what "Every Part Of A Mail Message Is Scanned Or The Message Is Not Clean" states holds for it.
- So a table, a list of requests or records, or a note that states a sender, a content type or an encoding, holds no part, and nesting them reaches no limit, however long it is and however often it repeats them.

## Every Part Of A Mail Message Is Scanned Or The Message Is Not Clean

- Each part a mail reader finds in a message, attached messages and every message of a mailbox included, is scanned as the bytes its stated encoding decodes to, whatever its content type or disposition.
- Each yEnc, uuencoded and base64 block is scanned as its decoded bytes in any text of the message, whatever else the lines it stands in are read as: a body, headers, the text before a section's first delimiter and after its last, and the text a part or another block decodes to.
- A block behind the opening line of another, or inside its data, is scanned too.
- Base64 that goes on after its padding, in a part or a block, is scanned in each way decoders read it.
- `multipart` stated without a subtype is read as a section.
- Text around the parts of a section that states an encoding is decoded as that encoding, and searched for blocks.
- A part the supported signature format's scanner does not scan is scanned as extra content (`specs/extra-content.lazyspec.md`).
- A message found as extra content whose first content header and all after it are those of a message already opened is matched on its own bytes and not opened again, since its parts are the same.
- Lines longer than Debar reads at once decode as if read whole.
- Where a line can be read in more than one way, and content depends on which, the message is `incomplete`, naming `damaged-structure`: a delimiter not written exactly as its boundary is stated, a mailbox separator that no message follows, and a header block that breaks off or holds two lines that are no header. A header block that breaks off names nothing where every place its text may start at is scanned and no way to read the text from there is left out: no line read as part of the header states a type but `text/plain`, an encoding but a number of bits such as `8bit` or `8-bit`, or a disposition, and, below an encoding that is not `8bit` or `binary` to every reader, no line holds base64 alone. Below a number of bits spelled in another way, such as `8-bit`, the text is scanned decoded from each such place too.
- Content that cannot be scanned leaves the message `incomplete`, naming why (`specs/scan-results.lazyspec.md`): a section whose boundary is missing, empty or never appears, an encoded block with a line that does not decode or that never ends, a BinHex file that starts below other text or is not one although a header says so, yEnc, uuencoded or base64 text that is quoted, one fragment of a `message/partial`, an S/MIME message, and an encrypted part, or PGP text, quoted or not. A limit reached in any message of a mailbox is named.
- Reading a message again for this takes time proportional to its length, charged to `limits.extra-content-work`, and what it keeps meanwhile, the boundaries its headers state included, is held within `memory.extra-content`, never within what the message's other parts need; what does not fit is named.
- Base64 and yEnc data ends at a line of a delimiter's form that no header declared, when a content header follows it, and the message is `incomplete`, naming `damaged-structure`.
- A line dropped from what a part was scanned as does not count as scanned: the part is scanned as extra content too.
- Damage, uuencoded data and content that does not fit `memory.extra-content` are named unless another reading of the same lines answers for them: the quoted-printable decoding their headers state, when every escape in it is well formed, or, for uuencoded data, its block decoded whole. Either answers only once what it decoded to has been scanned.
- That decoding answers for a part, and for what was made of the part, only when it holds a part read the same way from the same place to the same end, and for a block only when it holds one announced there. A part the text as written reads on past a delimiter it already knew ends at that delimiter. Base64 data is not answered when an escape changes more of it than its end.
- What the supported signature format's scanner scans in the message is still scanned.

## An Ordinary Mail Message With Nothing Detected Is Clean

- A message signed with S/MIME or PGP, one with another message attached, a calendar invitation, a bounce, a read receipt, a newsletter and a message with attachments and pictures are each `clean` with nothing detected.
- So is a mailbox whose separators, `From ` with an address and a date, follow no blank line, and text whose first line only starts with `From `.
- So is a mailbox holding a message whose section never closes before the next message begins.
- So is a message holding an uuencoded file, forwarded as an attached message in quoted-printable any number of times.
- So is a catalogue of translations whose first text follows the header at once, whether its encoding is spelled `8bit`, `8-bit` or `16bit`, and whether some of its texts look like header lines.
- So is a message of a text and several documents attached in base64, and one whose first header is its content type, forwarded as an attached message in quoted-printable.

## A Container Signature For Mail Is Tested On The Attachments Of A Mail Message

- One that names `CL_TYPE_MAIL`, and one for any container, is tested on each part of a multipart message and on each bounced message found in a text. A message without parts is tested when its headers state one encoding, other than 7bit and uuencode. What matches is reported on the message.
- A message attached without an encoding is not tested. The parts inside it are, as parts of the attached message, and what matches is reported on that one.
- The entry's name is the `filename` the part's headers state, or else their `name`; for a yEnc file whose headers state an encoding it is the name its yEnc line states. Each byte but an ASCII letter, a digit, `.` and `_` is `_`, a byte above 127 first losing its highest bit unless the name is percent-encoded.
- A name ends before a byte left without any bit. In a disposition its opening quotation mark then stays, as `_`.
- Without a `filename`, and whatever `name` is stated, it is `unknown` when the headers hold a disposition, `mixedtextportion` for text shown in the message and not sent as unencoded plain text, and `textportion` for a message's own text and a message attached in an encoding.
- With neither it is `attachment`. A bounced message is `bounce`.
- Its two sizes are the length of the bytes the part is scanned as, even when a limit leaves the part unscanned. Its position is 0, it is never encrypted, and no CRC-32 is compared.
- It is not tested on the parts of a message scanned as extra content.
- Names leave the parts the memory they need: when it runs short, the names are left out, the parts are still scanned, and the limit is reported as reached. Without a signature that tests a name, none is held.

## MIME Parts Nested More Than 64 Deep Are Not Opened, Whatever The Recursion Limit

- With the recursion limit above 64, a part inside 64 multipart bodies nested in the message's own is scanned, and one a level deeper is not, the recursion limit reported as reached.
