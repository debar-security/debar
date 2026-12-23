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

- At the settings `docs/serverless.md` gives for a function of 1 GiB, what only the normalised script of such a page shows is detected, and such a page with nothing to detect is `clean`.

## spill.check-at-start Is Off By Default, And Off It Refuses Nothing

- `spill.check-at-start` is `false` by default.
- Off, memory below one scan's peak and free space below `spill.space` refuse nothing: the scan runs, and the shortage of free space is only warned of.
