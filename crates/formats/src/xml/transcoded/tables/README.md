# The encodings of one byte that a document in XML may declare

The three tables hold facts, not code: they were made by asking the `iconv` of the GNU C Library 2.41, the library the
reference scanner reads documents with, for the character of every byte in every encoding it opens by a name that the
declaration of a document may hold.

- `names.table`: one line for each encoding, all its names in small letters, each between two bars.
- `one_byte.table`, little-endian: the number of encodings in two bytes; for each encoding, in the order of the names,
  its kind in one byte and the numbers of its lower and its upper half in two bytes each; then the halves, 128
  characters of two bytes each. Encodings share the halves they have in common. `ffff` stands for a byte without a
  character, `fffe` for a byte that only begins a character or shifts to characters of two bytes. The kinds are 0 for
  characters that stand alone, 1 for accents that stand before their letters, 2 for shifts to characters of two bytes;
  from 3 on, letters are joined with the marks after them as the first, second or third block of `joins.table` says.
- `joins.table`: a block each for windows-1255, windows-1258 and TCVN, made by asking for every pair of bytes, and for
  every byte after each joined letter. A block holds the number of letters that wait for a mark and the number of bytes
  that are marks, in one byte each; for each byte the number of the letter it is, for each byte the number of the mark
  it is, 0 for none; then for each letter and each mark the character they are joined to, two bytes little-endian, and
  the number of the letter that character is in turn, 0 for none. A joined letter is numbered apart from the same letter
  written as one byte: only the Hebrew ones join a further mark.
