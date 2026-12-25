# 64-bit Windows executables packed by a packer other than UPX, or with UPX's pack header changed

- **What**: A 64-bit Windows executable packed by a packer other than UPX, or packed by UPX with its pack header removed or altered, as some programs do to stop `upx -d`.
- **What Debar does instead**: The executable is matched as its packed bytes; what it unpacks to is never looked at. Debar recognises no such packer, so nothing says so, and an otherwise complete scan with nothing detected reports nothing found. The reference scanner unpacks no 64-bit executable either, so its verdict is the same.
- **Why**: Not built. Unpacking one adds detections beyond the reference, which a comparison must prove, and `upx -d` does not restore a program whose pack header is changed.
- **Status**: Not yet. [#703](https://github.com/debar-security/debar/issues/703).
