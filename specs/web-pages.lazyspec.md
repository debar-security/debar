> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Web pages

What signatures see of a file typed as HTML, as a user of the supported signature format observes it: three views of the page, one without its comments, one without its tags, and one holding its normalised scripts.

## A Web Page Is Matched Through Its Page Without Comments And Its Page Without Tags

- Signatures for web pages and signatures for any kind of file are matched against the page without comments, then against the page without tags, and a detection in either is reported on the page.
- The page's own bytes are not matched, unless a switch line of the databases says so.
- An offset in a signature counts from the start of the view it is matched in.

## The Page Without Comments Is The Page Lowercased, With Comments Left Out And References Decoded

- Letters outside character references are lowercased, and each run of whitespace in text is one space.
- A comment, from `<!` to the first `>` after it, is left out.
- Character references such as `&amp;`, `&#65;` and `&#x42;` are decoded.
- Inside a script or a style, whitespace is left out and `'` is written as `"`.

## The Page Without Tags Holds The Page's Text And Its Links

- Text outside tags, scripts and styles is kept, lowercased, and each run of tags, whitespace and character references is one space.
- The `href` of a link and the `src` of an image are written as they stand in the page, each followed by a space.

## Bytes At Or Above 0x80 Reach The Page Without Tags As The Supported Format Writes Them

- Consecutive bytes at or above `0x80` are taken in groups of up to three.
- A group's first byte is written, then its second byte twice, so `é` (`c3 a9`) is written `c3 c3` and `中` (`e4 b8 ad`) is written `e4 b8 b8`.
- The page without comments keeps those bytes as they are.

## A Web Page In UTF-16 Or UTF-32 Is Matched Through The Same Views

- A page in UTF-16 or UTF-32, little-endian or big-endian, that starts with a byte-order mark is matched through its views, and a signature written for the page in single bytes detects it.
- So is one without a mark in little-endian UTF-16, in big-endian UTF-16 when it starts with `<?`, and in UTF-32 when it starts with `<`.
- A character above `U+007F` reaches the views as those of its bytes that are not zero, but in little-endian UTF-16 as one byte, its high byte times 16 plus its low byte, kept to 8 bits.
- The own bytes of a page in little-endian UTF-16 are then matched by signatures for any kind of file; those of a page in the other encodings are not.
- A page in little-endian UTF-16 whose one-byte form a database lists as trusted has no detection in its views, and a hash of that form detects nothing.
- It holds for a page in an archive, and a page with nothing to detect is `clean`.

## A Page's Odd Spellings Are Read As The Supported Format Reads Them

- In a script or a style, the byte right after a `<` that opens no end tag is written as it stands, so `<'` stays `<'`.
- A reference by number is hexadecimal when an `x` follows nothing but zeros, so `&#0x41;` is `A`, as `&#x41;` is.
- A letter that a link names by number keeps its case in the page without tags.
- The two bytes `a1 43` are a full stop in a link, as they are in text.
- A quote in a link that does not end it is written as `"`.
- A `data:` URI starts after its scheme however the scheme is written, by references too.
- A page's scripts hold each script up to the first byte after its end tag that is not whitespace.

## A Hash Of A Page's View Detects The Page

- A hash signature listing the hash and size of the page without comments, or of the page without tags, is reported on the page.

## A View Of A Web Page A Database Trusts Loses Only Its Own Detections

- Where a database lists the hash of one view of a page as a false positive, and not the page's own, what signatures find in that view is not reported, and the page's other views and the files in its `data:` URIs are matched and reported.
- Its scripts are the same bytes as a page and as text, so a hash that trusts them trusts both.
- With nothing else detected, the page is `clean`.
- A page whose own hash is listed, or that lies in a file whose hash is, has no detection in any view.

## A Page Of Any Size limits.file-size Admits Is Matched Through Every View

- `debar scan` at its default settings detects what only the page without comments, only the page without tags or only the scripts show in a page as large as `limits.file-size`, and such a page with nothing to detect is `clean`.
- A page with a script that needs more memory to normalise than `memory.picture-or-script` is matched through every view but that script: with nothing detected it is `incomplete`, naming `memory.picture-or-script`. In a page inside a 7z archive whose PPMd model takes 256 MiB, a script may hold about 192 MiB less than that setting.
- Raising `limits.file-size` alone does the same for the larger pages it admits.

## The Comparison Report Does Not Match A Page Larger Than 40 MiB

- In `debar comparison-report`, a file typed as HTML of more than 40 MiB is reported with no detection, whatever signatures its bytes hold, and `normalised-page-size` is named among its limits.

## The Comparison Report Does Not Match A Page Larger Than 8 MiB Through Its Page Without Tags

- In `debar comparison-report`, a file typed as HTML of more than 8 MiB is not matched through its page without tags, and `page-without-tags-size` is named among its limits; one of exactly 8 MiB is matched through it.

## Text Found To Be A Web Page Is Matched Through Its Views

- A text file retyped as HTML while its own bytes are matched is then matched through its page without comments and its page without tags.

## Without Every Match, A Detection In The Page Without Comments Ends The Page's Matching

- Without every match, a page whose page without comments holds a detection is not matched through its page without tags.

## A Web Page's Scripts Are Matched As A Page And Then As Text

- After the page without tags, the page's normalised scripts are matched by signatures for web pages and signatures for any kind of file, then by signatures for text and signatures for any kind of file.
- Signatures for text do not see the page without comments or the page without tags.
- In `debar comparison-report`, a page of more than 8 MiB still has its scripts matched.

## A Page's Scripts Are Written As The Supported Format Normalises Them

- Every `<script>` element, whatever its language, is written as `<script>`, its tokens and `</script>`, and scripts are separated by a newline.
- Whitespace and comments are left out, a space is kept only between two letters or digits, and everything is lowercased.
- Strings are written in double quotes with their escapes decoded, and a string added to a string is written as one.
- Names declared by `var`, as a function or as a parameter are written `n000`, `n001` and on, numbered afresh in each script.
- `eval` and `unescape` of a string are replaced by what they decode to.

## Decoding Adds At Most The Decoded-Script Limit To A Page's Script

- Text decoded from `eval`, `dF` and unpacking is taken into one script up to `--max-decoded-script-size` bytes, 16 MiB by default.
- Decoded text beyond the limit is left out of the page's scripts.
- A limit of 0 takes in all of it.

## Making A Web Page's Views Never Costs More Than Twice What It Is Charged

- Every byte of a page read to make its views, every byte of a script read, decoded or unpacked, every step over a script's tokens, names and functions, every byte of a view written and every step of a search through a page's style counts against the scan work limit, each time it is done.
- Pages built to need the most work for their size take at most twice the instructions the work they are charged stands for, beyond a small clean file.
- An ordinary page is charged at most twice the instructions its scan takes.
- Four hundred packed functions, each called at the end of 2 MiB of ordinary code, at most double what the page is charged without them.

## Scripts That Take Longer Than The Scan Work Limit Hide Nothing Else

- Where a page's scripts take long to unpack, the page without comments, the page without tags and its `data:` files are matched before the unpacking goes on.
- What matching the scripts needs is kept back from the `data:` files: where they take all the rest of `limits.scan-work`, the files not yet scanned are left out, `scan-work` is named, and the scripts are matched as far as they were unpacked.
- The `data:` files take nothing of `limits.objects` or `limits.scan-size` from the scripts' own views, which are admitted as they would have been before them.
- Unpacking then takes what is left of `limits.scan-work`, but for three things: reading the page once more, the most that writing the scripts' own text can take, however unpacking changes it, and matching that text at up to twice the cost a byte that the page without comments took.
- Where that is not enough, the script unpacking stopped in and every script after it are written as they stand, the page's scripts are matched whole, `scan-work` is named and, with nothing detected, the page is `incomplete`.
- This holds wherever the scripts stand in the page, whether they are few or many.
- Where matching the scripts takes longer than was set aside for it, what was detected before is kept and `scan-work` is named.
- A script cut by `limits.decoded-script-size` is named whether the scripts are unpacked at once or later.

## A Data URI In A Web Page Is Matched As An Object Of Its Own

- A `data:` URI starting a tag's argument value is written as a mail message: `From html-normalise`, `Content-type: ` and the URI's media type lowercased, `Content-transfer-encoding: base64` when that media type holds `;base64`, an empty line, then the URI's data.
- In that data, a `%` and two hex digits are written as the byte they name, and character references are left out.
- Each message is matched as an object of its own after the page's scripts, or before them where the scripts take long to unpack, so its base64 data is decoded and matched as the message's part.
- Without every match, a detection in one of the page's views leaves its `data:` URIs unmatched.

## A Container Signature For Web Pages Is Tested On The Files In A Page's Data URIs

- One that names `CL_TYPE_HTML`, and one for any container, is tested on what a `data:` URI of a web page holds, with the name, sizes, position and encryption a part of a mail message has: the media type is that part's content type. So data without `;base64`, as an unencoded message, is not tested. Where the page's own type is `CL_TYPE_HTML_UTF16`, one that names that type is tested instead of one for `CL_TYPE_HTML`.
- The container size is the length of the page, for each of its `data:` URIs.
- One that names `CL_TYPE_MAIL` is not tested there, nor where the page lies in a mail message. On that message's own parts it is, and the page is then one of them.
- What lies in a file so found is tested under that file's own type: an entry of a ZIP under `CL_TYPE_ZIP`, a file in the `data:` URI of a page found there under that page.

## An Image In A Web Page's Style Is Matched As An Object Of Its Own

- The base64 data of each `url(data:…;base64,…)` in the text of a page's `<style>` elements is decoded and matched as an object of its own, before the page's views.
- `url`, `data:` and `base64` are recognised in lowercase only, whitespace may stand before `(`, around `base64` and before the data, and the URI may be in double quotes.
- In the style text a carriage return is kept and counted, and a line feed is a space, but for one in the whitespace that starts one of the 8,191-byte pieces the page is normalised in, which is kept as it is.
- Data that is not padded base64 free of whitespace is not decoded, and no image after it in the page's style is matched.
- Where the page's style holds a `data:` after data that is not decoded, the page is not wholly scanned, naming `web-page-style-after-undecodable-data`.
- An image the scan's limits do not admit is not matched, and the limit is named.
- Where a `</style>` is acted on fewer than 8 bytes into one of the 8,191-byte pieces the page is normalised in, the page's normalising stops there, no image in its style is matched, and the page is not wholly scanned, naming `web-page-cut-short-at-a-style-end`.
- In a page only Debar finds, the normalising goes on past such a `</style>`, and the images in its style and the rest of the page are matched.
- A page whose style images are all matched is not reported not wholly scanned.
