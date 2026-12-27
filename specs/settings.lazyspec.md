> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Settings

How each setting is named and set, and what `debar settings` shows.

## Every Setting Has A Scoped Name, A Type, A Default, A Unit And A Description

- Its name is `<scope>.<setting>`, in lower case with words joined by hyphens, and no two settings share one.
- `debar settings --describe` gives each setting's type, default, unit, what it does, whether a request may set it, and whether it applies live or at restart.
- A setting that bounds a resource also gives what it bounds and how it sizes the machine.

## Every Setting Says When To Change It And How To Size It

- `debar settings --describe` gives each setting's `when to change` and `how to size`, neither empty.
- No setting's description names a profiler, a build command, a CI runner or a processor model.

## debar settings --format json Prints Every Setting As One JSON Document

- `--format json` prints one JSON object whose `settings` array holds every setting the text listing holds, in the same order, each with its `name`, `value` and `source`, and, where the text listing adds them, `resolved` and `followed`.
- With `--describe`, each also has its `scope`, `setting`, `does`, `when_to_change`, `how_to_size`, `type`, `unit`, `takes`, `default`, `environment`, `per_request`, `applies` and `changes_results`, the same as the text listing says; one that bounds a resource has `bounds` and `sizing`, and one that grants something has `grants`.
- With `--describe`, the object's `one_scan` also gives `peak_memory_bytes`, `kept_bytes` and `spill_bytes` as the text listing does, each `null` where it is unbounded.
- `--format` takes `text` or `json`; any other format is refused, and `debar settings` exits 4 printing no settings.

## A Setting Is Set On The Command Line By Its Scoped Name

- `--limits.file-size=10MiB` sets `limits.file-size` to 10 MiB.

## A Setting Is Set In The Settings File Under Its Scope's Table

- `--settings-file FILE` names a TOML file with one table per scope, such as `file-size = "10MiB"` under `[limits]`.
- A switch is a TOML boolean and a count a TOML integer or string; a size, a duration and `unbounded` are strings.

## A Setting Is Set By The Environment Variable Its Name Gives

- The variable is `DEBAR_`, the scope, two underscores and the setting, in upper case with hyphens as underscores: `limits.file-size` is `DEBAR_LIMITS__FILE_SIZE`.
- A `DEBAR_` variable without two underscores is not a setting and is left alone.
- A variable whose name starts with `DEBAR_` and is not UTF-8 text is refused, and `debar settings` exits 4.

## The Command Line Wins Over The Environment, And The Environment Over The Settings File

- A setting given nowhere keeps its default.

## Sizes And Durations Take Units, And An Unbounded Value Is Written unbounded

- A size takes `B`, `KiB`, `MiB`, `GiB` or `TiB`, and a duration `ms`, `s` or `min`; a number without its unit is refused.
- `unbounded` is accepted only by a setting that may be unbounded, and 0 is never read as unbounded.

## An Unknown Setting Or A Value It Cannot Take Is Refused, Naming It

- On the command line, in the settings file or in a `DEBAR_<SCOPE>__<SETTING>` variable, the refusal names the setting and where it was given, and `debar settings` exits 4 printing no settings.
- A table in the settings file that is not a scope is refused the same way, even an empty one.
- A name in `update.optional-databases` or `update.minimum-versions` that is not one of the publisher's databases as the format writes it, whatever its letters' case, is refused the same way, and so is `none` beside another name.

## A Value Too Large For Its Setting Is Refused With The Largest It Takes

- `limits.depth` takes at most 99 and is never unbounded.
- A number too large to hold is refused as too large, naming the largest value the setting takes.

## In A Shared Folder, A Scanner Looks For A Newer Image Well Within update.keep-replaced-images-for

- `update.keep-replaced-images-for` takes no less than 15min, and a smaller value is refused, naming the least it takes.
- With `image.shared-folder-written-only-by-updater` on, an `image.check-interval` of `unbounded`, or of more than a tenth of `update.keep-replaced-images-for`, is refused, naming both, and `debar settings` exits 4 printing no settings.
- An `image.check-interval` of a tenth of it or less is taken.

## A Settings File Larger Than 1 MiB Is Refused

- The refusal names the file, and `debar settings` exits 4 printing no settings.

## A Settings File Another User Could Change Is Refused

- A file owned by neither the user Debar runs as nor the administrator is refused, naming the file, its owner and `chown`.
- A file its group or others may write is refused, naming the file, all its permission bits and `chmod go-w`.
- The administrator's own file, such as one a container platform mounts, is taken whoever Debar runs as.
- The file opened is the one judged and read, whatever takes its name after.
- A link is followed, and what it reaches is judged, not the link; the folder holding the file is not judged, as an image's on a local filesystem is not.
- The refusal exits 4, from `debar scan` and `debar settings` alike, and nothing is scanned or listed.

## A Settings File That Is Not A Regular File Is Refused At Once

- A pipe nobody writes to, a directory or a device, a terminal included, is refused, naming it and saying to write the settings to a file, and `debar settings` exits 4 printing no settings.
- A terminal named as the settings file does not become the one that controls Debar.

## debar settings Names What Is Wrong With An Option It Cannot Read

- `--limits.objects 7` is refused suggesting `--limits.objects=7`.
- `--settings-file` given twice, with no file after it, or joined to its file by `=` is refused saying which.
- An argument that is not an option is refused naming it.
- Each refusal exits 4 printing no settings.
- `--help` prints the usage and exits 0.

## debar settings Prints Every Setting's Effective Value And Where It Came From

- Each setting is one line, `<scope>.<setting> = <value>`, followed by its source: the default, the command line, the variable's name or the settings file's path.
- The output, with or without `--describe`, is itself a settings file, which read back gives the same values.
- A settings file's path is shown with its control characters escaped, so a path holding a line break cannot add a setting.

## debar settings --describe Ends With One Scan's Peak Memory, Kept Content And Temporary Space

- `debar settings --describe` ends with three comment lines for the effective settings: one scan's peak memory, the content one scan may keep in memory and its spill together, and the temporary space one scan's spill may take.
- Each is given in bytes, or as `unbounded`.
- Peak memory and kept content are `unbounded` when a setting they count is.
- Temporary space is `spill.space` as the settings make it, whatever the limits are: a size, or `unbounded` when `spill.space` is `unbounded`.
- At `spill.space` `auto`, that size is what `auto` resolved to: one scan's worst case in whole steps of 16,842,752 bytes where `spill.directory`'s free space holds it for each scan at once, and the share it does hold otherwise, even with a limit `unbounded`.
- Temporary space is 0 bytes when `memory.produced-bytes` is `unbounded`, and at `auto` when `memory.produced-bytes` holds all of kept content, since nothing then spills.
- A setting that is one term of one of them, lowered by an amount, lowers it by that amount for each time the figure counts it: `memory.picture-or-script` once in peak memory while it and 64 MiB of `memory.decoder` are above what matching one object holds with the whole of `memory.decoder`, and not at all below that, `limits.decoded-solid-archive-size` once, `limits.scan-size` twice and `limits.file-size` once for each of ⌊`limits.depth` ÷ 2⌋ + 1 views in kept content.
- At `auto`, where the free space holds one scan's worst case, a lowering that stays within a whole step leaves temporary space as it was, and a larger one lowers it by whole steps.
- The three figures are one scan's, whatever `threads.scans` is: each scan running at once has its own spill and `spill.space`, and none is shared between scans.

## A Setting Debar No Longer Has Is Refused, Saying What To Use Instead

- Given in the settings file, the environment or on the command line, `spill.mode`, `limits.regular-expression-instructions-per-step`, `limits.vba-module-size`, `update.disk-space`, `update.program-proof-values` and `update.program-proof-steps` are each refused, naming the setting, where it was given and what to do instead: the setting that does its work, or to leave it out.
- So is the former name of a setting, naming the setting it is now: `limits.files` is `limits.objects`, `limits.scan-time` is `limits.scan-work`, `limits.certificate-trust-time` is `limits.certificate-trust-work`, `limits.module-outputs` is `limits.excess-container-records`, `limits.solid-blocks-kept` is `limits.decoded-solid-archive-size`, `limits.extra-size` is `memory.extra-content`, `limits.extra-files` is `limits.extra-content-objects`, `limits.added-scan-time` is `limits.extra-content-work`, `limits.program-time` is `limits.all-programs-work`, `memory.regenerated-reading` is `memory.container-reading` and `memory.signature-trust` is `memory.certificate-trust`.
- The refusal exits 4 and nothing is listed.
- `debar matched-content`, which takes some of the settings, refuses them with the same words.

## A Setting At auto That Follows Another Takes Its Value And Says So

- At `auto`, their default, `limits.regular-expression-object-size` is `limits.file-size`, `limits.extra-content-objects` is `limits.objects`, `limits.extra-content-work` is `limits.scan-work`, and `image.largest-copied` is the larger of 4 GiB and `update.image-size`.
- Where the setting followed is `unbounded` and the one following it takes no `unbounded`, it takes a default of its own: 10,000 objects, 120 s or 4 GiB.
- `debar settings` lists the value taken, and after the source names `auto` and the setting followed.
- A value given for one of them is used as given, whatever the setting it would follow is.
- The settings digest is the one the same values give when set explicitly.
- A scan given a lower value of a followed setting for itself takes the lower value for what follows it too, and none given for one scan raises what follows it past the process's own.

## debar scan And debar settings Warn When spill.space Is Below One Scan's Worst Case

- When `spill.space` keeps fewer spill steps than one scan's produced content can need beyond `memory.produced-bytes` at the effective limits, `debar settings` and `debar scan` print a warning on standard error naming `spill.space`, the steps it keeps and the steps needed.
- `debar settings` still lists every setting and exits 0.
- With `limits.scan-size` or `limits.file-size` unbounded, one scan's worst case is unbounded, so every bounded `spill.space` is warned of.
- At `auto` resolved below one scan's worst case, the warning names `auto` and `spill.directory`, whose free space it is a share of.
- At `auto` resolved to one scan's worst case, at `unbounded`, at a value keeping the steps needed, or with `memory.produced-bytes` unbounded, nothing is warned.

## debar scan And debar settings Warn When spill.directory Has Less Free Space Than spill.space

- When the free space `spill.directory` offers this user is below `spill.space`, `debar settings` and `debar scan` print a warning on standard error naming `spill.directory`, its free bytes and `spill.space` in bytes.
- When the free space of `spill.directory` cannot be read and `spill.space` is a size, the warning names `spill.directory` and why.
- At `auto`, `spill.space` is resolved within that free space as the process starts, so nothing is warned.
- At `unbounded`, or with `memory.produced-bytes` unbounded, nothing is spilled past a bound, so nothing is compared and nothing is warned.

## debar scan And debar settings Refuse A memory.budget Below One Scan's Peak, And Any While That Peak Is Unbounded

- One scan's peak memory is computed from the effective settings, as `architecture-overview/ARCHITECTURE.md` gives it under "Peak memory".
- A `memory.budget` below it is refused, naming `memory.budget`, its bytes and the peak's, and nothing is listed or scanned.
- While a setting the peak counts is `unbounded`, every bounded `memory.budget` is refused, naming the peak unbounded.
- A `memory.budget` of at least the peak, or `unbounded`, is taken.

## debar scan Refuses An Image Needing More Matching State Than memory.matching-state

- An image whose signatures need one scan to hold more matching state than `memory.matching-state` is refused at start: nothing is scanned, the exit is that of refused settings, and the refusal names `memory.matching-state` and both amounts in bytes.
- With `memory.matching-state` at least what the image needs, it scans.
