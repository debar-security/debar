# LHA headers damaged in several places behind an end mark

- **What**: A file of an LHA archive that stands behind another archive's end mark, when its header is damaged by more than one byte changed, inserted or deleted, or two bytes side by side changed, so that its method mark is lost, and no readable header follows it. A header of level 2 or 3 that states a wrong length for itself counts as damaged once already.
- **What Debar does instead**: The bytes are matched as part of the archive, and the file is not unpacked. Nothing names them.
- **Why**: Too little is left of such a header to tell it from the bytes ordinary archives have behind their end mark.
- **Status**: No.
