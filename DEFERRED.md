# Deferred

Initiatives outside the first release. Each is taken up as its own piece of work when someone needs it. One item per `##`.

## An in-process library interface

A library other software links and calls directly, in addition to the daemon and the commands.

## Language bindings

Wrappers for other languages over the library interface.

## Mail filter

Scanning mail as it passes through a mail server.

## On-access scanning

Scanning files as they are opened or written.

## Windows and macOS

The first release is Linux only. Techniques tied to Linux stay inside the platform layer so other systems are not ruled out.

## YARA rules and further signature formats

The next initiative after the first release: YARA rules beside the first format's signatures, in the same scan, each format's reference detections a floor, then further formats. The engine changes it needs (several formats in one image and scan, scan rules per format, a result model with format, source and matches, YARA's condition language and parsed facts) are audited on issue #62, and each is designed and recorded in DECISIONS before it is built.
