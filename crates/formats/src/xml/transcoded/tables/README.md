# The encodings of one byte that a document in XML may declare

The two tables hold facts, not code: they were made by asking the `iconv` of the GNU C Library 2.41, the library the
reference scanner reads documents with, for the character of every byte in every encoding it opens by a name that the
declaration of a document may hold.

- `names.table`: one line for each encoding, all its names in small letters, each between two bars.
- `one_byte.table`, little-endian: the number of encodings in two bytes; for each encoding, in the order of the names,
  its kind in one byte and the numbers of its lower and its upper half in two bytes each; then the halves, 128
  characters of two bytes each. Encodings share the halves they have in common. `ffff` stands for a byte without a
  character, `fffe` for a byte that only begins a character or shifts to characters of two bytes. The kinds are 0 for
  characters that stand alone, 1 for Hebrew letters joined with the points after them, 2 for accents that stand before
  their letters, 3 for shifts to characters of two bytes, 4 for Vietnamese letters joined with the tones after them.
