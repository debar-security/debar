> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Updates

What `debar update --from FOLDER` does with a folder the publisher's mirroring tool fills, and what it leaves at `image.path`.

## debar update Publishes A Folder's Signed Databases As One Generation At image.path

- The image at `image.path` is the same file as the image of one generation in `update.directory`, which also holds the databases it was built from.
- A scan through `image.path` detects the format's test object.
- It exits 0 and prints the generation and each database's version and signed time.
- Run again on the same folder while the set is within `update.max-age`, it publishes nothing and says nothing is new.
- The image at `image.path` is readable by all and writable by none, with no set-user, set-group or sticky bit.
- An `image.path` whose file name is as long as the filesystem allows is published.
- An `image.path` whose file name starts `.debar-publishing`, the updater's own names beside the image, is refused.
- An `image.path` in a folder whose path leaves no room for the updater's partial link within 4095 bytes is refused before anything is written, and the next update proceeds.

## An Update Takes Only Whole Databases Their Publisher Signed

- A database changed by one byte is refused, with its detached signature and without it.
- A folder holding a locally patched, unsigned or loose database is refused.
- A refused update exits 1, says `image.path` is unchanged, and leaves it as it was: the same file, or none.
- A source file's name is printed with its control characters escaped.
- A source entry that is a symbolic link or a socket is refused without being opened.

## A Detached Signature Carrying More Than 16 Certificates Is Refused Before Any Key Is Used

- The update is refused, naming the bound.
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

- An image of another layout version, with nothing new to take, is replaced by one compiled from the same databases, and a scan through `image.path` detects the format's test object.
- A damaged image, with nothing new to take, is replaced the same way.
- The update says it replaced an image this scanner cannot read, and why.
- An image this scanner reads, with nothing new to take, is left as it was, and the update says nothing is new.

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
- With `--replace-unaccounted-image`, the update publishes over it.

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

## A Publication Whose Partial Link Cannot Be Removed Keeps Its Generation Until The Link Is Removed

- The next update removes the link, then the generation.
- This holds when the next update has nothing new to publish, and when the link is in another folder than `image.path`'s.
