# EGG file names in the code pages of single countries

- **What**: Characters outside ASCII in the name of an EGG file marked with a code page such as 949 (Korean) or 932 (Japanese). Names in UTF-8 and UTF-16 are read whole.
- **What Debar does instead**: The name is tested against container signatures as the bytes the archive stores. The scanner whose signatures Debar supports turns it into UTF-8 first, so a container signature that spells such characters in UTF-8 is not made by Debar. Every other field, the file's content and names in ASCII are tested alike.
- **Why**: Turning them into UTF-8 needs tables Debar does not carry. No container signature in the official databases tests an EGG, and none spells a character outside ASCII.
- **Status**: Not yet.
