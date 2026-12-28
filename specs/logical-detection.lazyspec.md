> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Logical detection

What a scan reports for a file whose content a logical signature describes.

## A File Is Detected Under A Logical Signature's Name Exactly When Its Expression Holds

- Each subsignature's matches in the file are counted. A body in one part counts once at each distinct start; one in several parts counts as the next section states.
- `&` holds when both sides hold, `|` when either does.
- `=N`, `>N` and `<N` after a subsignature compare its count of matches.
- `=N`, `>N` and `<N` after parentheses compare the sum of the matches inside; `,M` after it also asks for at least `M` distinct subsignatures to have matched.
- A subsignature with alternatives of which one holds no bytes, as in `616263(64|)65`, counts a match with the bytes and one without them alike where they stand behind the fixed bytes their part is found by. Before those, as in `6162(63|)646566`, only a match with the bytes counts.
- A subsignature with alternatives none of which holds a byte, as in `616263(|)65`, never matches.
- A file for which the expression does not hold is not detected under the signature.
- The verdict of a detected file is a strong indicator.

## A Body In Several Parts Is Counted Once For Each Match Of Its Last Part

- One match counts once where the last part holds alternatives of several lengths, also when the byte after them repeats.
- A match of the last part is placed by the first three fixed bytes that stand together in it or, where no three do, by the longest run of them, the last of those equally long.
- Three bytes that begin with two zero bytes place it as others do only where the part begins with them and the third is not zero. Where such a run is the longest, the first run of two other bytes before it places the part, if there is one.
- A lone byte or a boundary asked for before the part's first bytes does not change what the part begins with.
- With the modifier `i`, zero bytes place the part as any other bytes do.
- Matches placed at one point count once, whichever alternatives fit before and after it.
- A body with the modifiers `w` and `a` has a wide and a narrow form. Each counts on its own, also where both are placed at one point.
- Matches placed at two points count twice, also where they share their start or their end.

## A Logical Expression Is Read Without Operator Precedence

- Without parentheses, an expression splits at its first `&` or `|`: `0|1&2` is `0|(1&2)`.
- Inside parentheses, it splits at the last: `(0&1|2)` is `(0&1)|2`.

## A Subsignature's Modifiers Match As The Signature Format Defines Them

- `i` matches letters in either case.
- `w` matches each byte followed by a zero byte, without widening gaps. With it `(W)` at an edge asks that no letter or digit followed by a zero byte is there; where the file ends right after a letter or digit, that one counts too.
- `a` with `w` also matches the bytes as written.
- `f` matches only where no letter or digit is beside the match.

## A Potentially Unwanted Signature Is Reported Only When Potentially Unwanted Detection Is On

- Without the setting, a file matching a signature from a potentially unwanted database is not detected under it.
- With the setting, it is detected, and the verdict is potentially unwanted.
- With a category filter, only signatures whose category the filter admits are reported.

## A Logical Signature With A Regular Expression Is Detected When Its Trigger Holds And The Expression Matches

- The expression is matched only when its trigger, an expression over the earlier subsignatures, holds.
- With an offset of `n` or `EOF-n` and no `r` flag, the match must start there; with `,m`, it may start up to `m` bytes later.
- With the `e` flag and a `,m` shift, the whole match lies within those `m` bytes.
- With the `g` flag, every match that does not overlap the one before counts; without it, at most one does.
- `$` also matches before a final newline, `\s` matches a vertical tab, `.` matches anything but a newline, and the `i` flag folds ASCII letters only.

## Regular Expressions Are Not Matched In A File Larger Than The Regular-Expression Limit

- By default the limit is 104,857,600 bytes; `--largest-regular-expression-object BYTES` sets it, and 0 lifts it.
- In a larger file, every other subsignature is still matched and every logical signature still evaluated.

## A Byte Comparison Holds When The Bytes After Its Subsignature's Last Match Compare As It States

- The bytes are read at the start of the referenced subsignature's last match, moved by the comparison's offset.
- Binary bytes are read in the order the comparison names; text is read as hexadecimal or decimal.
- Every comparison given must hold.
- A read that starts at the first byte of the file, or runs past its end, does not hold.

## A Logical Signature Whose Regular Expression Holds A Backreference Or Lookaround Is Detected When It Matches

- A backreference, numbered or named, matches only what its group captured.
- A lookahead or lookbehind, positive or negative, tests without consuming.
- An atomic group never gives back what it matched.
- Such an expression that exhausts 100,000 steps from one start, or 2,000 open choices, does not match.

## A Macro Subsignature Counts The Matches Of The Subsignature Before It That A Body Of Its Group Follows

- A macro, `${minimum-maximum}group$`, belongs to the subsignature written before it. A body belongs to a group when a line of an extended signature file for the same target gives it at the offset `$group$`; it is reported under no name of its own. Lines may give the same body to several groups, or to a group and a name: each then has it.
- A group is given where the part of its bodies found last starts. The first part of a body counts wherever it is found. A later part counts once another body, one with a name, one before a macro or one that marks a file type, has been found as far as the part before it, whether or not the first part of its own body is there.
- The first match of the subsignature is the one tested until it fails. It is tested each time a later match is found, and once more at the end of the file: it holds when the place the group was given last lies between the minimum and the maximum of bytes after its start. A test that holds adds one to the macro's count; one that does not takes one from the count of the subsignature, and the later match is tested from then on.
- A match of a body in several parts starts where its first part does. Of several places of the first part, that is the one the second part, where it was found last, is in reach of.
- A body before a macro is not matched where more than eight occurrences of one of its parts, too close to the next part, follow the one in reach; the same body without a macro is.
- Of one match alone a macro counts nothing, and a macro written first in its signature never counts.

## A Regular Expression Is Read As The Signature Format Reads It

- Text between `\Q` and `\E` is literal, in a class too, and a quantifier after it repeats its last byte; spaces and comments the `x` flag allows, and `(?#...)`, may stand before a quantifier.
- `{,n}` and counts with spaces between the braces are quantifiers; braces that hold no count are text. Spaces may stand in the braces of `\x{...}`, `\k{...}` and `\g{...}`.
- The `i` flag folds the single bytes and ranges of a class, and reads `[:lower:]` and `[:upper:]` as letters; it leaves other named sets as they are. `(?[...])` joins, shares and subtracts classes, and `(?xx)` skips spaces in a class.
- A backreference in its own group matches what the group captured the time before. Groups in the branches of `(?|...)` share their numbers.
- A lookbehind may vary in length, up to 255 bytes, and hold a backreference. It tries the longest reach of a branch first, and keeps what its groups captured.
- With the `m` flag, `^` matches after a newline unless the text ends there.
- `[[:<:]]` and `[[:>:]]` match at the start and at the end of a word.
- `\R` and `\X` take a carriage return with the newline after it as one. `\p{...}` and `\P{...}` read a byte as the character that has its number in ISO 8859-1.
- An expression may start with settings: `(*UCP)` reads `\w`, `\d`, `\s`, `\b`, named classes and the `i` flag over those characters too, `(*CR)`, `(*LF)` and `(*NUL)` name the newline, `(*BSR_ANYCRLF)` narrows `\R`, and `(*NOTEMPTY)` and `(*NOTEMPTY_ATSTART)` refuse an empty match. Settings that only make a search faster or shorten its limits change nothing.
- `(?n)` leaves plain groups unnumbered, `(?J)` lets groups share a name, of which a reference takes the first that has captured, `(?a)`, `(?aD)`, `(?aS)`, `(?aW)`, `(?aP)` and `(?aT)` keep named sets to ASCII, and `(?^)` returns to no options.
- `(*FAIL)` fails there, `(*MARK:name)` and callouts match nothing, and assertions, atomic groups and script runs may be spelled out, as `(*positive_lookahead:...)`. An assertion may be quantified.
- `(?(VERSION>=n.m)...)` compares with PCRE2 10.46, and what `(?(DEFINE)...)` holds is not matched where it stands.
- Where an expression holds a backreference, an assertion or a group beyond plain ones, a repeated byte, class or `\R` gives nothing back when what is written behind it is read as unable to start with what it repeats. A group that may match nothing at the end of an atomic group counts as unable: `x?(y)?+x` does not match `x`. `(*NO_AUTO_POSSESS)` switches this off.
- `\G` matches where the search started. `\K` moves the start of the match to where it stands.

## A Call Of A Group Matches The Group's Expression Again

- `(?1)`, `(?+1)`, `(?-1)`, `(?&name)`, `(?P>name)`, `\g<1>`, `\g'1'` and `\g<name>` match whatever the group could match there, not the text it captured as a backreference does. `(?R)` and `(?0)` match the whole expression again.
- A call may stand inside the group it calls. Another way through what a call matched is tried when what follows it fails.
- A greedy repeat of one byte at the very end of the expression gives nothing back, in a call of the whole expression too, so `a(?R)?b+` matches 18 `a` with 18 `b` behind them. A possessive repeat of a group keeps none of the other ways through its finished turns.
- What groups capture during a call is forgotten when it ends.
- A group that calls itself before it has matched a byte ends the search as one that holds too many choices open does: the signature does not match, and `regular-expression-choices` is named among the limits reached.

## A Condition Chooses The Branch Of A Regular Expression That Is Tried

- `(?(1)yes|no)` and `(?(<name>)yes|no)` try `yes` when the group has captured and `no` when it has not. Without a `no`, a condition that does not hold matches nothing and goes on.
- `(?(R)...)` holds inside any call, and `(?(R1)...)` and `(?(R&name)...)` inside a call of that group.
- A lookahead or lookbehind as the condition holds when it does by itself, and keeps what its groups captured.

## A Regular Expression Is Matched Where The Reference Scanner Passes A Match Over

- An expression matches although it starts with a possessive group that holds `.*`, or holds a `{0}` group with a branch after its first that starts with `^`, or holds an extended class and a lookbehind.
- An expression matches although it holds a group that refers to itself, such as `(]|\1*)}` on `}`, or repeats `\v` or `\h` before a class that takes the same byte, such as `\v?\Sa` on the byte 0x85 and an `a`.
- An expression matches although it lowers its own limits at its start, such as `(*LIMIT_MATCH=5)(?:a|b)*c` on `ababc`. The limits of the configuration apply to it.
- An expression matches although another of the same databases calls itself without end on the file, such as `((?1)a|b)`.
