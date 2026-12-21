> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Serverless

What a function running `debar scan` once per invocation relies on, with `spill.check-at-start` on as the serverless recipe in `docs/serverless.md` sets it.

## With spill.check-at-start, debar scan Refuses To Start When This Process May Use Less Memory Than One Scan's Peak

- The memory this process may use is the least of its control groups' limits and the machine's memory.
- What the scans need is one scan's peak at the effective settings for each scan `threads.scans` runs at once, and at most `memory.budget`.
- When the memory is below what the scans need, or one scan's peak is unbounded, nothing is scanned, the exit is that of refused settings, and the refusal names `spill.check-at-start`, the memory and the peak, and the recipe `docs/serverless.md`.
- When a control group's limit cannot be read for any reason but its absence, or the process's control group lies outside the mounted hierarchy, it is refused the same way, naming why.
- With the memory at least what the scans need, it scans.

## With spill.check-at-start, debar scan Refuses To Start When spill.directory Has Less Free Space Than spill.space

- When the free space `spill.directory` offers this user is below the disk `spill.space` lets one scan's spill take, for each scan `threads.scans` runs at once, nothing is scanned, the exit is that of refused settings, and the refusal names `spill.check-at-start`, `spill.directory`, its free bytes, `spill.space` and `threads.scans`, and the recipe `docs/serverless.md`.
- When the private spill directory cannot be made, or the free space cannot be read, it is refused the same way, naming why.

## With spill.check-at-start, debar scan Removes The Spill Directories Ended Processes Left Before It Scans

- A spill directory an ended process left in `spill.directory`, such as one made by an invocation killed at its time limit, is removed with everything in it before the scan starts, and the scan's result is the one it gets without it.

## spill.check-at-start Is Off By Default, And Off It Refuses Nothing

- `spill.check-at-start` is `false` by default.
- Off, memory below one scan's peak and free space below `spill.space` refuse nothing: the scan runs, and the shortage of free space is only warned of.

## A Serverless Invocation Scans Its Object Within 50 ms Of Starting, With spill.check-at-start On

- It is the instructions one `debar scan` takes, from its start with the official image to its result for one small file, with `spill.check-at-start` on, `threads.scans` at 1 and `image.map-overlay-in-place` on, counted the way "Debar Is Ready To Scan Within 50 ms Of Starting, With Every Pinned Database In Its Image" counts them.
- At most 50,000,000, as there, with an empty spill directory and with one an ended process left to sweep.

## One Serverless Invocation's Peak Memory Stays Within The Function The Recipe Sizes

- The settings of `docs/serverless.md` give one scan's peak of 1,053,052,292 bytes, the figure the recipe states, and that peak with the 64 MiB the process holds once ready is within the 1.5 GiB the recipe gives a function.
- The peak heap of one invocation under those settings, scanning a detected object or a decompression bomb, is at most that peak plus 64 MiB.

## A Decompression Bomb Ends Its Own Serverless Invocation Not Wholly Scanned

- With the settings of `docs/serverless.md` and `spill.check-at-start` on, a gzip stream that decodes to 400 MiB ends `debar scan` with exit 2, the verdict incomplete and a finding that names `limits.file-size`, and detects nothing.
- It ends the same way with `memory.produced-bytes` at 0B, spilling what it decoded, and leaves nothing in `spill.directory` but the empty lock file of its private directory.
- The same object scanned in the same sandbox before and after it gives the same exit and result.

## A Warm Sandbox Scans After An Invocation Was Killed While Spilling

- An invocation killed while its scan spills leaves its private directory in `spill.directory`.
- The next invocation, with `spill.check-at-start` on, is not refused, removes that directory, and gives the result it gives where nothing was killed.
