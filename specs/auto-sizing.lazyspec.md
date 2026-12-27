> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Auto sizing

How `spill.space` and `memory.budget` at `auto` fit what the process starting may use: resolved once, when its settings are made, into bytes that are then the setting.

## spill.space At auto Is One Scan's Worst Case, At Most An Equal Share Of 7/8 Of spill.directory's Free Space For Each Scan At Once

- The share is 7/8 of the free space this user has in `spill.directory`, divided by the most scans that can run at once, rounded down to whole spill steps of 16,842,752 bytes.
- The most scans that can run at once is `threads.scans`, or the number of one scan's peaks `memory.budget` holds where that is fewer; `debar settings` shows the number and which of the two set it.
- Where the share holds one scan's worst case, `spill.space` is that worst case.
- Where it does not, or the worst case is unbounded, `spill.space` is the share, and the warning says what would make it larger: more free space, and fewer `threads.scans` where they set how many scans share it, or a smaller `memory.budget` or fewer `threads.scans` than it holds where it does.
- No more scans run at once than 7/8 of that free space holds at `spill.space` each, though a scan whose own settings are tighter needs less memory and more of them would fit `memory.budget`.
- Where one scan spills nothing at the effective settings, as with `memory.produced-bytes` unbounded, `spill.space` is no space, and the free space is not read.
- Where `spill.directory` does not exist, the free space is that of the nearest directory above it, which `debar settings` names, and the missing directory fails a scan only where it first spills.

## memory.budget Is auto By Default, And At auto Is 7/8 Of The Memory This Process May Use Beyond 64 MiB, And At Least One Scan's Peak

- `memory.budget` is `auto` by default.
- The memory this process may use is the least of its control groups' limits and the machine's memory.
- At `auto`, `memory.budget` is 7/8 of that memory less 64 MiB.
- Where that is below one scan's peak, `memory.budget` is one scan's peak, and `debar settings` and `debar scan` warn, naming the peak, the memory and how far the peak is past 7/8 of it.
- Where one scan's peak is unbounded, `memory.budget` is `unbounded`.

## debar scan Stays Within The Memory An auto memory.budget Was Sized From, However Many threads.scans Are Asked For

- It is measured as the most memory the process has resident while it scans a folder of 160 files, large pictures and archives, with 64 `threads.scans` and the `memory.budget` that `auto` gives a process of 1 GiB: at settings whose budget holds one scan's peak, and at settings whose budget holds three.
- Every file is scanned to its end.
- `debar scan` starts no more scan threads than `memory.budget` holds of one scan's peaks.
- The memory that ended scans freed and the process has not given back is at most an eighth of `memory.budget`, beside it: where the process holds more private memory than that and the 64 MiB of the ready process, a scan that ends gives back every free page before the next is admitted on its peak.

## A Setting Resolved From auto Is Listed In Bytes With Where They Came From, And Every Result's Settings Digest Covers Them

- `debar settings` lists the resolved bytes, not `auto`, and after the source names `auto` and the free space, the memory and the scans at once it was resolved from.
- The settings digest is the one the same resolved bytes give when set explicitly, so two environments that resolve `auto` differently give different digests.
- The settings digest in a `debar scan` result differs where the resolved `spill.space` differs.
- A scanner the library makes from settings still at `auto`, such as the defaults, resolves them as it is made.

## A Setting At auto Whose Environment Cannot Be Read Refuses A Scan's Start, And debar settings Lists It Unresolved With Why

- When `spill.space` is `auto` and the free space of `spill.directory` cannot be read, `debar scan` and the library refuse the settings with the exit of refused settings, naming `spill.space`, `spill.directory` and why.
- When `memory.budget` is `auto` and the memory this process may use cannot be read, they refuse them the same way, naming `memory.budget` and why.
- `debar settings` lists such a setting as `auto`, unresolved, naming why, and exits 0.
- A size or `unbounded` reads nothing from the environment.
