> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Links in mail

What a scan reports for the links in a mail message, checked by default against the lists of monitored and allowed addresses the databases hold (`.pdb`, `.gdb` and `.wdb` files), as a user of the supported signature format observes it. Every name here is potentially unwanted, and is reported on the message.

## A Link In Mail Shown As A Monitored Domain It Does Not Lead To Is Reported

- A link whose text shows an address at a domain an `H` line lists, or below it, and that leads to another registered domain, is `Heuristics.Phishing.Email.SpoofedDomain`.
- So is one whose real and shown addresses together match an `R` line.
- A link shown with `https:` that leads to an address without it is `Heuristics.Phishing.Email.SSL-Spoof`, and one whose real address holds an encoded null byte is `Heuristics.Phishing.Email.Cloaked.Null`, each only when the domain shown is monitored.
- A title, a picture, a frame or an image-map area is an address its link shows, and a form's action is where the links in the form lead.
- In a form with an action, a picture, a frame or an area inside a link ends what the link's text has shown so far, and only the text after it is checked.
- A link to the registered domain it shows, one that shows no address, and one that shows a domain no line lists are not reported.

## A Link An Allowed Line Names Is Not Reported As Disguised

- An `M` line allows the real host it names to show the host it names, and an `X` or `Y` line every pair of addresses its expression matches.
- Such an expression, and that of an `R` line, matches only an address that also holds the text the expression ends with, as the signature format reads that text on its own: back to the last `*`, `?`, `.` or class of more than 16 bytes, in lower case and upper case as written.
  - In a class each byte is there when it is named an odd number of times, and the end of a range is named twice: `[a-g]` is a to f. A class ends at its first `]`, so `[[:alpha:]]` is a class and a `]`.
  - `^`, `\<`, `\>`, a count such as `{2}`, and the `i` of `(?i)` are characters of that text.
  - Where 32 bytes or more of that text are compared and reach the start of the address, what the text holds before them is not asked for.

## A Link In Mail To An Address Listed By Its Digest Is Reported

- An address is looked up by the SHA-256 of its whole host and of its host's last two, three, four and five labels, each with its whole path, its path without its query, no path, and up to three folders of it.
- An `S1:F:` line reports `Heuristics.Phishing.URL.Blocked`, an `S2:F:` line `Heuristics.Safebrowsing.Suspected-phishing_safebrowsing.clamav.net`, and an `S:F:` line `Heuristics.Safebrowsing.Suspected-malware_safebrowsing.clamav.net`, whatever the link shows.
- Of two lines of one digest, an `S:W:` line allows it whichever is loaded first, and otherwise the one loaded last decides.
- In a text with no link of its own, an address written out is looked up too.

## The Links Of A Message's Text Are Checked In Each Part The Signature Format Checks

- The body of a message that is not multipart, and each text part shown inline that is not plain unencoded text, are checked, decoded, whatever kind of text they say they hold.
- They are checked beside a style that holds images, also where data in it is not decoded. In a text whose reading stops at a `</style>` none is, and the message is not wholly scanned, naming `web-page-cut-short-at-a-style-end`.
- A text part with a name and no encoding stated is checked as its lines decoded as base64.
- An attachment, a part that is not text, a text larger than the signature format's scanner checks, a web page outside mail and a message the databases do not type as mail are not checked.

## Checking The Links Of A Message Counts Against The Scan Work Limit

- A message with more links than the scan work limit allows to check is not wholly scanned, naming that limit.
- With no monitored address in the databases, no link is read, and a text only for the images in its style.

## Ordinary Mail That Links Where It Says Is Not Reported

- With the pinned databases, a message with links that show the address they lead to, a tracking address behind plain words, and a monitored domain shown over a link to that domain is clean.
