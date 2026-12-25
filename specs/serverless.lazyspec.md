> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Serverless

What a function running `debar scan` once per invocation relies on, with `spill.check-at-start` on as the serverless recipe in `docs/serverless.md` sets it.

## With spill.check-at-start, debar scan Refuses To Start When This Process May Use Less Memory Than One Scan's Peak

- The memory this process may use is the least of its control groups' limits and the machine's memory.
- What the scans need is one scan's peak at the effective settings for each of the most scans that can run at once under `threads.scans` and `memory.budget`.
- When the memory is below what the scans need, or one scan's peak is unbounded, nothing is scanned, the exit is that of refused settings, and the refusal names `spill.check-at-start`, the memory and the peak, and the recipe `docs/serverless.md`.
- When a control group's limit cannot be read for any reason but its absence, or the process's control group lies outside the mounted hierarchy, it is refused the same way, naming why.
- With the memory at least what the scans need, it scans.

## With spill.check-at-start, debar scan Refuses To Start When spill.directory Has Less Free Space Than spill.space

- When the free space `spill.directory` offers this user is below the disk `spill.space` lets one scan's spill take, for each of the most scans that can run at once under `threads.scans` and `memory.budget`, nothing is scanned, the exit is that of refused settings, and the refusal names `spill.check-at-start`, `spill.directory`, its free bytes, `spill.space` and `threads.scans`, and the recipe `docs/serverless.md`.
- When the private spill directory cannot be made, or the free space cannot be read, it is refused the same way, naming why.
- At `auto`, a `spill.directory` whose free space cannot be read is refused before this check, as `specs/auto-sizing.lazyspec.md` says.

## With spill.check-at-start, debar scan Refuses To Start When spill.space At auto Gives Each Scan Less Than One Spill Step

- When 7/8 of the free space `spill.directory` offers this user, shared by the most scans that can run at once under `threads.scans` and `memory.budget`, is less than one spill step of 16,842,752 bytes for each, nothing is scanned, the exit is that of refused settings, and the refusal names `spill.check-at-start`, `spill.space`, `spill.directory`, its free bytes, `threads.scans` and the recipe `docs/serverless.md`.
- Off, `spill.space` resolves to no spill steps, which `debar settings` lists, and nothing is refused.

## With spill.check-at-start, debar scan Removes The Spill Directories Ended Processes Left Before It Scans

- A spill directory an ended process left in `spill.directory`, such as one made by an invocation killed at its time limit, is removed with everything in it before the scan starts, and the scan's result is the one it gets without it.

## The Recipe's Settings Match A Web Page With A Script Of 10 MiB Through Every View

- At the settings of `docs/serverless.md`, and with what it lowers for a function of 512 MiB, what only the normalised script of such a page shows is detected, and such a page with nothing to detect is `clean`.

## spill.check-at-start Is Off By Default, And Off It Refuses Nothing

- `spill.check-at-start` is `false` by default.
- Off, memory below one scan's peak and free space below `spill.space` refuse nothing: the scan runs, and the shortage of free space is only warned of.

## A Serverless Invocation Scans Its Object Within 50 ms Of Starting, With spill.check-at-start On

- It is the instructions one `debar scan` takes from its start to its result for one small object given as a stream, with the official image and the settings of `docs/serverless.md`, counted the way "Debar Is Ready To Scan Within 50 ms Of Starting, With Every Pinned Database In Its Image" counts them.
- At most 50,000,000, as there, with nothing in `spill.directory` and with a directory an ended process left there to sweep.
- The image is mapped in place, neither copied nor read whole: the peak heap of that invocation is at most the 64 MiB a ready process holds.

## The Default Settings Start In A Function Of 1 GiB With A 512 MiB /tmp

- With `threads.scans` at 1 or at 4 and every other setting at its default, `memory.budget` resolves to 880,803,840 bytes, 7/8 of the memory beyond 64 MiB, and holds one scan's peak, so one scan runs at once and no shortage of memory is warned of.
- `spill.space` resolves to 27 spill steps, 454,754,304 bytes, and the start check refuses nothing.

## What A 512 MiB /tmp Does Not Hold Is Named spill-space And Leaves The File Incomplete

- At the default settings and the `spill.space` a 512 MiB `/tmp` gives, with `spill.check-at-start` on, `debar scan` starts, reports a detected object, and scans whole a 7z archive whose three files of 95 MiB each are compressed together and kept decoded.
- With `limits.scan-size` raised to 1 GiB, five such files are more than those steps and `memory.produced-bytes` hold: the verdict is `incomplete`, with exit 2 and a finding naming `spill.space`, never `clean`.
- With room for what they decode to, the file after them is detected and no `spill.space` is named.

## One Serverless Invocation's Peak Memory Stays Within The Function The Recipe Sizes

- The settings of `docs/serverless.md` run one scan at a time.
- One scan's peak memory at them and the 64 MiB the process holds once ready are together within 1 GiB, and with what the page lowers for a function of 512 MiB, within 512 MiB.
- Where `/tmp` is memory, a full `/tmp` of 512 MiB beside them is within 1.5 GiB, and with what the page lowers, within 1 GiB.
- The peak heap of one invocation, from its start to its result, is at most that peak and those 64 MiB, for a detected object and for a decompression bomb given as a stream.

## A Decompression Bomb Ends Its Own Serverless Invocation Not Wholly Scanned

- With the settings of `docs/serverless.md`, a gzip stream that decodes to 400 MiB ends `debar scan` with exit 2, the verdict `incomplete` and one finding, which names `limits.file-size`, and detects nothing.
- With `limits.file-size` above `limits.scan-size` and `memory.produced-bytes` at 0B, so that all it decodes spills, it ends the same way naming `limits.scan-size`.
- Either leaves nothing in `spill.directory` but its private directory with an empty lock file.
- An object scanned in the same sandbox before and after gets the same exit and the same result.

## A Warm Sandbox Scans After An Invocation Was Killed While Spilling

- An invocation killed while its scan spills leaves its private directory in `spill.directory`, once at least one spill step of 16 MiB is on disk.
- The next invocation, with the settings of `docs/serverless.md`, is not refused, removes that directory, and gives the verdict, detections and findings it gives in a sandbox where nothing was killed.
