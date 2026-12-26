# What a Symbian 9 package does not let Debar read

- **What**: In a package of Symbian 9 (`specs/symbian-packages.lazyspec.md`), the files its controller names are scanned, and so is the controller, unpacked, but the controller is not read: packages embedded in it, and what it says of each file, such as its name, are not decoded. Certificates and signatures are not checked, nor the checksums of either form.
- **What Debar does instead**: The unpacked controller is scanned as one object.
- **Why**: Not built yet.
- **Status**: Not yet.
