> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Updates

What `debar update` does with a folder the publisher's mirroring tool fills (`--from FOLDER`) or with the mirrors in `update.mirrors` that serve its output, and what it leaves at `image.path`.

## debar update Publishes A Folder's Signed Databases As One Generation At image.path

- The image at `image.path` is the same file as the image of one generation in `update.directory`, which also holds the databases it was built from.
- A scan through `image.path` detects the format's test object.
- It exits 0 and prints the generation and each database's version and signed time.
- Run again on the same folder while the set is within `update.max-age`, it publishes nothing and says nothing is new.
- The image at `image.path` is readable by all and writable by none, with no set-user, set-group or sticky bit.
- An `image.path` whose file name is as long as the filesystem allows is published.
- An `image.path` whose file name starts `.debar-publishing`, the updater's own names beside the image, is refused.
- An `image.path` in a folder whose path leaves no room for the updater's partial link within 4095 bytes is refused before anything is written, and the next update proceeds.

## An Update Whose Report Cannot Be Written Exits 5, And Its Work Stands

- When standard output cannot be written, such as a pipe its reader has closed, an update that publishes, finds nothing new or waits for its mirrors exits 5, and `image.path` and `update.directory` are as that update leaves them.
- A warning that cannot be written to standard error changes neither.

## A Folder With Patches, Signatures And A Text File Beside Its Databases Is Published From Its Databases Alone

- The folder, laid out as the publisher's mirroring tool lays it out, holds `.cvd` databases, `.cdiff` patches, detached `.sign` files and `dns.txt`.
- `debar update --from` takes the databases and their detached signatures, reads nothing else, and publishes one generation that detects the format's test object.
- A database file the format does not take whole and signed, in the same folder, still refuses the folder.

## An Update Takes Only Whole Databases Their Publisher Signed

- A database changed by one byte is refused, with its detached signature and without it.
- A folder holding a locally patched, unsigned or loose database is refused.
- A refused update exits 1, says `image.path` is unchanged, and leaves it as it was: the same file, or none.
- A source file's name is printed with its control characters escaped.
- A source entry that is a symbolic link or a socket is refused without being opened.

## A Detached Signature Longer Than 64 KiB, Or That Cannot Be Read, Is Refused

- One longer than 64 KiB is refused before it is read further or decoded, naming the signature file and the bound.
- One for Debar's functionality level that cannot be read, or whose certificates' dates cannot, is refused; the signature in the database's header does not stand in for it.
- `debar-compiler` refuses both as the update does, and the image at `image.path` is left unchanged.
- A pipe without end that bears the signature's name is refused the same way.
- The next update from the same folder, with the publisher's signature in place, is made.

## A Held Detached Signature That Is Now Refused Is Replaced By The Publisher's, And Never By An Older Database

- A generation in use may hold a signature file that is longer than 64 KiB or cannot be read, as one an earlier release accepted. The next update from a folder or a mirror that offers the same version of that database takes it again and publishes a new generation.
- An older version of the database is refused as before.
- From a source without that database the update is refused, naming the held signature file and what to do, and `image.path` is left as it was. This holds also where `update.optional-databases` names the database.

## A Mirror Without A Held Database Whose Signature Is Refused Is Passed Over For The Next

- It is passed over also where `update.optional-databases` names the database, with a warning, and a later mirror that has it gives it again.
- When the mirrors asked lack only that database the update is refused, naming the held signature file and what to do, and `image.path` is left as it was.
- The update after one that took it again finds nothing new.

## A Mirror's Detached Signature Longer Than 64 KiB Is Ended There, And The Next Mirror Is Tried

- The download ends once it passes 64 KiB, or before it starts when the mirror states a greater length, naming the file's address and the bound.
- The mirror is passed over without another attempt, and the update from the next one exits 2.
- With no other mirror the update is refused, and `image.path` is left as it was.

## Refusing A Detached Signature Of At Most 64 KiB Takes At Most A Fixed Amount Of Work And Memory

- `debar-compiler` refuses one within 10,000 million instructions and 1 MiB of memory for each of these, counted and not timed:
  - one that carries no certificate;
  - one whose set of certificates is as long as the file has room for;
  - one whose certificates' names have as many parts as the file has room for;
  - one with as many certificates, or as many signers, and as many values as are read;
  - one with as many certificates as are read, each of the largest key that is used, two to a level of a chain to no trusted root.
- One that holds more than 2,048 values, at whatever depth, is refused before any is decoded, naming the bound.

## A Detached Signature Carrying More Than 16 Certificates Is Refused Before Any Key Is Used

- The update is refused, naming the bound.
- The same bound holds for the members of every other set the signature holds, and is judged before any member is decoded.
- The image at `image.path` is left unchanged.

## A Signing Key Beyond 8192 Bits Or An Exponent Outside 3 To 32 Bits Is Refused Before Use

- The update is refused, naming the limits.
- The image at `image.path` is left unchanged.

## A Database's Name And Version Are Read Only From What Its Signature Covers

- An old database whose header claims a newer version is refused, with its detached signature renamed to match and without it.
- A database renamed to another database's name is refused, with its detached signature renamed to match.
- A database signed only by the signature in its header is taken, with the version its signed contents carry.

## An Update Refuses A Database Below Its Floor

- A database below `update.minimum-versions` is refused, naming the floor.
- A database the current generation holds is refused when a raised `update.minimum-versions` puts it below its floor.

## An Update Refuses A Set Without One Of The Publisher's Databases Unless update.optional-databases Names It

- The publisher's databases are those the format lists, and by default an update needs every one, from the folder or mirror it takes from or held by the current generation.
- The refusal names each missing database and the setting, from a folder and from a mirror alike, and leaves `image.path` as it was: the same file, or none.
- An update with nothing new to take is refused in the same way when the set the current generation holds lacks one.
- A mirror that lacks one is passed over for the next, and the update that publishes warns, naming the mirror and each missing database.
- With `update.optional-databases` naming each missing database, the update publishes; a database it names is still taken from the folder or mirror used if that offers it, but no further mirror is asked for it.
- A database the current generation holds and the setting names is kept when the source no longer offers it, from a folder and from a mirror alike, unless its held signature file is now refused. A mirror answering anything for it but that it is not found fails as for any other database.
- A held database the setting does not name, not found on a mirror, refuses that mirror, naming the file and the setting.

## An Update Refuses A Set Whose Newest Signature Is Older Than update.max-age

- The age is counted from the newest time a publisher signed a database in the set.
- `unbounded` takes a set of any age.
- A database the format expects to move, such as `daily`, is itself refused when older than `update.max-age`.
- A set with nothing new is refused once it is older than `update.max-age`, and `image.path` is left as it was.

## The Compile Runs In Its Own Process Within update.compile-memory And update.compile-time

- A compile that needs more than `update.compile-memory` fails the update.
- A compile still running at `update.compile-time` is ended and fails the update.
- Either leaves `image.path` as it was.
- On a system that can confine it, the update says the compile ran confined.

## An Update Compiles Only Confined Unless confinement.required Is Off

- `confinement.required` is on by default.
- With it on, the update says the compile ran confined, or refuses where the system cannot confine it.
- With it off where the system cannot confine the compile, the update publishes and says the compile ran unconfined.

## An Update Refuses An Image Larger Than update.image-size

- A compile whose image is larger than `update.image-size` fails the update, naming the setting.
- It leaves `image.path` as it was.
- The refused compile leaves no unfinished file in `update.directory`.

## An Update Rebuilds An Image This Scanner Cannot Read From The Databases It Holds

- A scan with an image of another layout version is refused, naming the command that compiles the databases again.
- An image of another layout version, with nothing new to take, is replaced by one compiled from the same databases, and a scan through `image.path` detects the format's test object.
- A damaged image, with nothing new to take, is replaced the same way.
- The update says it replaced an image this scanner cannot read, and why.
- An image this scanner reads, with nothing new to take, is left as it was, and the update says nothing is new.

## An Own Signature Debar Does Not Support Refuses The Update Unless update.skip-unsupported-signatures Is On

- An update whose `update.own-databases` holds a database Debar does not support, or a signature program it cannot run yet, is refused, naming it and what the program needs, and `image.path` keeps the image it had.
- With `update.skip-unsupported-signatures` on, the update publishes, the other own signatures detect, and every scan result says what was left out.
- An image of another layout version compiled from such an own database is not replaced: the update is refused in the same way.
- With the setting turned off again and nothing else changed, the next update is refused, naming the database, and once it is gone the update publishes.
- The refusal is told in the compiler's words on one line, without the unfinished files the update has already removed.

## An Update Whose Publisher Signed A Program Debar Cannot Run Yet Warns, Names It And Exits 2

- The update publishes. Its warning names the program, the database that holds it and what the program waits for, such as a call Debar does not know, and it exits 2.
- Each later update that finds nothing new warns in the same way and exits 2.
- Every scan result counts the program in `signatures_left_out`.
- `update.skip-unsupported-signatures` changes none of this.

## An Update Warns Of Each Start-Up Program It Does Not Obey And Exits 0

- An update that publishes with a signature program attached to the loading of the databases warns, naming each such program, whatever it asks for, and the database that holds it, and exits 0, whoever signed it.
- More than one of them is no reason to refuse.
- The other programs run, those of the publisher among them, and no scan result says that signatures were left out.
- A program attached to a file's metadata is accepted without a warning; the account names it.
- An update that finds nothing new exits 0 and does not say it again.

## An Update Takes An Own Signature Program Whether It May Run Or Not

- A signature program in `update.own-databases`, in a file of its own or in an unsigned container, is published whether `matching.unsigned-programs` is on or off, and the setting changes nothing of the image.
- A scan with the setting on runs it. A scan with it off names it on each file where it would have run, and that file is `incomplete`.

## An Update Refuses A Database Signed With An Expired Certificate Unless update.allow-expired-database-certificates Is On

- A database whose certificate, or any above it, has expired or is not valid yet at the moment of the update is refused, naming the file, the dates, the time the clock gave and the setting, and `image.path` is left as it was: the same file, or none.
- An update that finds nothing new judges the databases of the current generation, and those of `update.own-databases`, in the same way.
- With `update.allow-expired-database-certificates` on, the update publishes, and names each such database, as does each later update that finds nothing new.
- With the setting on, a database whose signature does not verify is refused all the same.

## An Update Names What It Did Not Read Of An Own .ioc File

- An update that publishes with a damaged `.ioc` file in `update.own-databases` says its name, the line and the damage, in the compiler's words, and exits 0.
- It names each such file it read no hash from in the same way.

## An Own File Named Almost Like A Database Refuses The Update, And Any Other Left Unread Is Named

- A file in `update.own-databases` whose name holds a database's extension but does not end with it refuses the update, naming it, and `image.path` keeps the image it had.
- A file there whose name holds no database's extension is not read, and the update that publishes names it and exits 0.

## An Update Whose Own Databases Turn Switches Off Says Which

- An update that publishes prints one line for each switch a `.cfg` file in `update.own-databases` turns off that makes Debar scan less or match differently, naming the switch, the file and the line, and exits 0.
- An update that finds nothing new compiles nothing again because of them.

## An Update Whose update.own-databases Folder Holds No Database Is Refused

- A folder `update.own-databases` names that is empty, or holds only files that are no database, such as notes or a detached signature, refuses the update before a mirror is asked for anything, and `image.path` keeps the image it had: the same file, or none.
- The refusal names the folder, and says to leave the setting out when there are no own databases.

## An Update That Publishes Without An Own Database The Generation In Use Held Warns Once

- An update that publishes an image without a database the generation in use holds a copy of from `update.own-databases` says so in a warning and exits 2, whether the file was taken out, renamed or missing, or the setting was left out.
- The next update that finds nothing new exits 0 and does not say it again.
- Changed contents under the same name, a file that is no database gone, and the same files in another folder are not warned of.
- A file, or a container, that held only signature programs of a kind that never runs detected nothing, and is not warned of when gone. One that also held a signature that detects is.

## An Update Names Every Own Database That Is Gone Before The New Image Is In Place

- The warning names every one, however many there are, and is written before `image.path` names the new image, so an update killed while it warns has left the image it had, and the next update warns again.
- Once the image is published, a second warning says that it is.

## An Update With No Image In Use Compares Own Databases With The Newest Published Generation

- When the image was removed from `image.path`, or `--replace-unaccounted-image` puts the new one over another file there, the newest generation in `update.directory` that was published is what the own databases are compared with; a generation that was never put in place is not.
- Where that generation's own copy cannot be read, the update warns that nothing could be compared, naming the folder, and publishes, exiting 2.
- An `update.directory` that holds no published generation, as one started anew, brings no warning.

## A Link Or A Folder In update.own-databases Refuses The Update

- The refusal names it, and `image.path` keeps the image it had.

## A Change To update.own-databases Alone Publishes A New Generation

- The operator's own signatures are detected through the new image.
- Own databases a generation already holds are compared whatever `update.download-size` is, so lowering it does not refuse the update.

## A Folder Read That Does Not Return Fails The Update Within update.download-time

- The update ends and exits 1, and the next update runs.
- Several stalled databases fail the update within one `update.download-time`, not one per file.
- A file that is neither a whole database nor its detached signature is never read.

## An Update Refuses Folders Other Users Could Write, And Runs Only Once At A Time

- `update.directory` writable by others is refused, naming it.
- While another updater holds the lock, an update ends at once, naming the lock.

## debar scan Maps The Image At image.path Unless --image Names Another

- Without `--image`, `debar scan` maps the image at `image.path`.
- With no image there, it refuses, naming `image.path` and `debar update --from FOLDER`.
- Given both, `debar scan` maps the image `--image` names.

## An Update Refuses To Publish Over An Image No Generation In update.directory Accounts For

- The refusal names `--replace-unaccounted-image`, and `image.path` is left as it was.
- With `--replace-unaccounted-image`, the update publishes over it, but never over anything that is not a regular file, such as a FIFO or a symbolic link, whatever the link leads to: the update is refused before anything is written, and it is left as it was.

## An update.directory Serves One image.path

- The first update to publish records its `image.path` in `update.directory`, as its folder's real path and its file name.
- In a store with no current generation, an update refused before it publishes records nothing.
- An update that finds its current generation records its `image.path` if the record is missing.
- An `image.path` inside `update.directory`, by whatever path reaches it, is refused, naming both, and nothing is published there.
- An update whose `image.path` resolves to another with that `update.directory` is refused, naming both, and neither image changes.
- An update ended between publishing and recording still leaves `update.directory` bound to the `image.path` it published to.
- A record left pending by an update that never published binds nothing.

## An Update Keeps The Current Generation And The Newest update.keep-previous Before It

- After each publish, `update.directory` holds the current generation and at most `update.keep-previous` earlier ones, beside those `update.keep-replaced-images-for` keeps in a shared folder: first the one `image.path` served when the update started, then the newest others that were published.
- A generation that was never published, such as one a crash left, is removed, whatever its number.
- A kept generation's image linked back at `image.path`, as the operator's own infrastructure does to recover from a bad update, makes that generation current, and the next update keeps it.

## In A Shared Folder, An Update Removes No Generation Until update.keep-replaced-images-for Has Passed Since Its Image Was Replaced

- With `image.shared-folder-written-only-by-updater` on, a generation whose image was replaced at `image.path` less than `update.keep-replaced-images-for` ago is kept, whatever `update.keep-previous` says.
- Once that time has passed, `update.keep-previous` alone decides whether it is kept.
- With `image.shared-folder-written-only-by-updater` off, `update.keep-replaced-images-for` keeps nothing.
- A generation that was never published is removed whatever the time.

## An Update Ended At Any Moment Leaves image.path Naming One Whole Generation's Image

- After the updater is killed at any point, `image.path` is either absent or the image of a generation holding its databases.
- After a generation is published, an update killed at any point leaves that generation's image or a whole newer one.
- The compile it had started ends with it.

## A Publication Whose Partial Link Cannot Be Removed Keeps Its Generation Until The Link Is Removed

- The next update removes the link, then the generation.
- This holds when the next update has nothing new to publish, and when the link is in another folder than `image.path`'s.

## debar update Publishes The Signed Databases A Mirror Serves

- Without `--from`, it takes each database the format lists, with its detached signature, from the first mirror in `update.mirrors` that serves them, and publishes them as one generation.
- Run again while the mirror serves the same versions, it asks only for each database's version and says nothing is new.
- A mirror that cannot be reached is tried `update.attempts` times, then the next mirror is, and the update exits 2, warning with the passed-over mirror's address.
- A mirror that serves none of the databases the format lists fails, and the next mirror is asked.
- With no mirror and no `--from`, it is refused, naming `update.mirrors` and `--from FOLDER`.

## A Mirror Whose Files Are Refused Is Passed Over, With A Warning Naming It

- A mirror is passed over for the next, without another attempt, when a database it serves fails verification, offers a version older than the current generation's, or is not found though the current generation holds it and `update.optional-databases` does not name it.
- The next mirror's databases alone are verified and published, and the update exits 2, warning with each passed-over mirror's address and what was refused.
- When every mirror fails, the update exits 1, naming each mirror's failure, and `image.path` is left as it was.

## A Mirror's Database Below Its Floor Is Refused And The Current Generation Stays

- A database below `update.minimum-versions` is refused, naming the floor, and `image.path` is left as it was.
- A database older than the version the current generation holds is refused, naming that floor.

## A Mirror's Tampered Or Unsigned Database Is Refused And The Current Generation Stays

- A database changed by one byte is refused, with its detached signature and without it.
- A database whose header carries no signature and that has no detached signature is refused.
- Each exits 1 and leaves `image.path` as it was.

## A Mirror's Set Older Than update.max-age Is Refused, Even With No Generation Yet

- A first update from a mirror whose newest database is older than `update.max-age` is refused, naming the setting, and leaves no image.

## A Mirror's Old Database Under A Relabelled Header And Version Answer Is Refused

- A database whose header and version answer claim a newer version than it was signed with is refused, with its detached signature renamed to match and without it, and `image.path` is left as it was.

## A Mirror's Body Without End Is Ended At update.download-size And The Current Generation Stays

- The update is refused, naming the bound, and `image.path` is left as it was.

## A Mirror That Stalls Is Ended At update.receive-timeout And The Current Generation Stays

- A download receiving less than one byte a second for `update.receive-timeout` is ended, the update is refused, and `image.path` is left as it was.

## A Mirror's Response Head Larger Than 16 KiB Is Refused And The Current Generation Stays

- The update is refused, naming the bound, and `image.path` is left as it was.

## A Redirect From HTTPS To HTTP Is Never Followed And The Current Generation Stays

- An HTTPS mirror, verified against the system's certificate authorities, that redirects to plain HTTP fails the update, and the plain address is never asked.
- `image.path` is left as it was.

## A Mirror Asking To Retry Later Is Left Alone Until Then, And The Wait Is Reported

- The update exits 3, takes nothing, names the mirror and the time it named, says how long ago the current databases were signed, and leaves `image.path` as it was.
- The next update makes no request to that mirror before that time.
- A kept time more than a day ahead, which only a clock that ran ahead can have written, is no wait: the next update asks that mirror again.

## A Source That Refuses Debar Or Is Not Configured Is Named With What The Operator Provides

- With no mirror and no `--from`, `debar update` exits 4 saying there is no default source and that the operator provides one, a folder with `--from FOLDER` or a server's address in `update.mirrors`.
- A mirror that answers 403 is named as refusing Debar, with the same statement of what the operator provides, and `image.path` is left as it was.

## A Proxy Given Credentials Over Plain HTTP To Another Host Is Refused At Start

- The update exits 1 naming `update.proxy`, before any request, and `image.path` is left as it was.
- The proxy's credentials are read only from `proxy-credentials` in `update.directory`; a setting naming another file is refused.
- A credentials file another user could read is refused, naming it.
