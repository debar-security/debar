> **lazyspec.** Humans edit freely. Agents change this only through
> `/lazyspec`, with its tests, in one edit.
>
> Each `##` heading is one requirement. Its test repeats that heading
> as its own name — to find it, search the tests for that text.

# Stopping a scan from outside it

What a scan does when something outside it, on another thread, asks it to stop: a daemon's drain (`shutting-down`) or its watchdog (`scan-wall-time`).

## A Scan Asked To Stop Ends With A Result Naming Why, And Is Never Clean

- A scan asked to stop with `shutting-down` gets an error record of kind `shutting-down`, retryable, with no `verdict`, its detections so far listed and marked `partial`.
- A scan asked to stop with `scan-wall-time` gets an error record of kind `scan-wall-time`, not retryable, with the `verdict` `detected` when it detected something before the stop and no `verdict` otherwise.
- A stopped scan names neither the `scan-time` limit nor its alert, however little of `limits.scan-time` it spent.
- No object it finishes once it is asked to stop is reported cacheable, so a result it cut short is never kept as an object's whole result.
- A scan that a fault ends, such as a file that can no longer be read, names that fault and not a stop asked for as it fails.
- When asked to stop twice, it names the reason it was asked for first.
- A stop asked for after the scan last checks for one, as once it has finished or once `limits.scan-time` has ended it, is ignored: the scan gives the result it gives unstopped, with one reason for how it ended.

## A Scan Asked To Stop Ends Within A Bounded Amount Of Work

- Asked to stop at any read of a file, a scan spends at most 135,168 units of work, about 4.3 ms of `limits.scan-time`, after the work it had spent when it last checked for a stop before the request, however much work the whole file takes.
- So does a scan asked to stop while a signature program runs, however much work the program's allowance would let it do; the run reports nothing and the scan ends as any stopped scan does.
- The stop records that work, so its caller can tell how much the scan spent after the request.

## A Stopped Scan Releases The Spill And The Store It Held

- With room for one scan's spill, a file whose decompressed content is spilled, stopped while it is scanned, ten times in turn, leaves the next scan of that file to spill it and finish with its detection.
- Scanned again after it was stopped, the same file gives the whole result a scan never stopped gives.

## A Scan Never Asked To Stop Gives The Same Result As One That Cannot Be Stopped

- For a clean file, a detected file, a compressed file whose content is spilled and a file cut short by `limits.scan-time`, a scan that can be stopped but never is gives the same verdict, detections, limits, completion and work spent.
