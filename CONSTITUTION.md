# Debar Constitution

Numbered hard requirements. They bind all code, specifications, study notes and releases.

## 1. Same Signatures, Every Detection The Reference Makes

For each supported signature format, Debar loads every database file unchanged. The reference scanner is the program the signatures were written for, at the one version pinned in that format's study folder. Its detections are a floor Debar always meets, never a ceiling. For the same file, databases and settings:

- **Whatever the reference detects, Debar detects**, with a verdict of the same class (strong or potentially unwanted).
- **Asked for every detection**, Debar reports every signature name the reference scanner reports. The order they are found in and how often one repeats are not part of the result.
- **Asked for one detection**, when the reference reports one, the name Debar reports is one the reference reports for that file when asked for every detection, and of the same class.
- **The reference's misses are not kept.** Where the reference fails to detect because of a defect, or because of a limit that exists for its own design's resources and that Debar can lift or widen without risk, Debar may detect more (§2). Each kind of detection Debar makes beyond the reference's is recorded with its cause in that format's study folder.
- **A detection beyond the reference is never a false positive.** That is the aim, and proof serves it: each kind of detection Debar makes beyond the reference's is admitted only once the comparison harness has proved it, and a kind not admitted is a defect. The proof is the reference making the same detection, under the same signature name and class, with the same trust and context the detection has in the whole file: no object containing it is one the databases mark as trusted, and every condition the signature places on its container or host holds. A view, such as a page without its tags, is not a file, and is proved through the reference handling the whole file with its limits raised through its own options, or through the object that produces the view. A kind that comes from a reference defect no option lifts is admitted only by a person's decision recorded with its evidence in that format's study folder, kind by kind, and even then each detection of that kind is proved on its own: the content it was found in is shown to be in the file by an extraction independent of Debar, and the reference makes the detection on that content with the same trust and context.
- **This proof binds signature formats that have a reference scanner.** Sources without one, such as hash and indicator feeds (ROADMAP piece 12), are bound by a proof rule of their own, written when that piece starts.

Native mode also offers every detection on request.

## 2. Observe At Least What The Reference Observes

Signatures were written and tested against what their reference scanner hands to matching: extracted content, normalised text, hashes, file types, container facts and offsets. Debar hands matching at least the same, even where the reference's behaviour looks wrong, so that every detection the reference makes, Debar makes.

- **Debar may hand matching more.** Where the reference hands matching less than a file holds, because of a defect or a limit set for its own design's resources, Debar may also match what it leaves out: content it skips, views it does not make, objects it does not reach. What Debar adds comes beside what the reference produces, never in its place.
- Everything a signature cannot observe is Debar's to do better: failures, memory use, speed, error handling and internal structure.
- A difference that loses something the reference hands to matching is a defect, unless a person has decided to keep it and it is recorded in that format's study folder with the evidence that no detection depends on it.

## 3. Debar's Code Is Its Own

Debar is written to its own design. No code is copied or translated from another scanner's source. A reference scanner is studied to learn what a signature observes, and run to compare results; neither puts its code into Debar. The one exception is the temporary linking §13 allows in a build that is not a release.

## 4. Study Material Stays Out Of The Repository

Everything taken from or written about a reference scanner's code and inner workings lives in the git-ignored `study/` folder: its source, its databases, notes on how it works inside, measurements of it and comparisons with it.

Committed files name a reference scanner for two things only: to say Debar supports its signature format, and to state the surface Debar is compatible with, meaning the commands, parameters, protocol messages, configuration options and output a user of that scanner sees. Compatibility is with that surface, never with the code behind it.

## 5. Knowledge Is Written Down With Its Evidence

What is known about a reference scanner lives in its study folder. Each claim cites the reference file and line it was read from, or the command that measured it. A claim from memory is not knowledge. Work that learns something new writes it there before it ends. The rules for an entry are in `study/README.md`.

## 6. One Pinned Reference Per Format

Every claim about a reference scanner and every comparison with it names the one pinned version. Moving the pin is a change of its own: it repeats the comparisons and re-checks every citation.

## 7. Requirements Are Married To Tests

What Debar promises is written as requirements, each proved by a test that repeats its words. The rule is the Specifications section at the end of this document; where requirements live is [lazyspec.md](./lazyspec.md).

## 8. Every Scanned Byte Is Hostile

No input causes a panic, an unbounded allocation, unbounded recursion or a loop without a bound. A size, count, offset or depth read from input is checked against the remaining limit before it is used. Every format module is fuzzed.

## 9. One Gate For Each Outside Resource

Each resource outside the process is reached through one place in the platform layer:

- **Scanned content** through the input gate, which bounds every read and counts it against the scan limits.
- **The filesystem** (databases, the compiled image, configuration, temporary space) through the filesystem gate.
- **The network** through the network gate.
- **Time and randomness** through their gates, so nothing else is non-deterministic.
- **Threads** through the threads gate.
- **Child processes**, and the resource limits a process sets on itself, through the process gate.

No other code opens a file, maps memory, opens a socket, reads the clock, draws a random number, starts a thread or a process, or sets a limit on its own process.

## 10. Layers Depend Downward Only

The layers are named in [architecture-overview/ARCHITECTURE.md](./architecture-overview/ARCHITECTURE.md). A layer uses the layers below it through their public interface. It never reaches upward, and never into another layer's internals.

## 11. Signature Formats And Interfaces Are Parts

The engine knows nothing of any one signature format or any one scanner's interface. A signature format is a part that turns its database files into the engine's own compiled form. A compatibility interface is a part that translates one scanner's commands, protocol, parameters and configuration onto Debar's native interface, and holds no scanning logic. Adding a format or an interface adds a part and changes no layer beneath it.

## 12. Speed And Footprint Are Budgeted And Tested

Start time, scan speed and memory are hard requirements, not aims. Each has a budget, written as a requirement and proved by a test that runs on every change from the piece that first makes it measurable. A change that exceeds a budget fails, like any other failing test.

- A budget is measured the same way on every run: on counts that do not depend on a shared machine's load, calibrated against the wall-clock and memory figures the budget promises.
- A budget is only raised by the owner's approval recorded on the pull request, with the measurement that forced it.
- Any other statement about start time, memory or speed comes with a measurement anyone can repeat.

## 13. No Borrowed Code In A Release

A build that is not a release may link a reference scanner's code to measure progress before Debar's own piece exists. Every borrowed piece is listed in [architecture-overview/ROADMAP.md](./architecture-overview/ROADMAP.md), and no release is cut while that list has an entry.

## 14. Open Source, The Same Terms For Everyone

Debar is licensed under the Mozilla Public License 2.0, and only under it. No one holds rights over Debar that others lack, and no part of it is offered under closed terms.

- Every contribution is made under the same licence and signed off under the Developer Certificate of Origin.
- Everything linked into a released program carries a licence that keeps Debar usable by any program that links it; the list is in [CODING-GUIDELINES.md](./CODING-GUIDELINES.md). A tool used only to build, test or measure Debar is not linked into it and needs only to permit that use.

## 15. Fail Loud

An error travels to the layer that can report it. None is swallowed, replaced by a default, or logged and forgotten. What a caller is told when a scan cannot finish is a written requirement, never the side effect of an ignored error.

## 16. Same Input, Same Verdict

The same file, databases and settings give the same result on every run and every supported platform. Time, randomness and thread scheduling never change a verdict.

Except that, by default, a Windows executable's signing certificates are judged at the time of the scan, as the reference judges them, so a signer's expiry can change a verdict over time; setting `matching.certificate-validity-time` to a fixed moment makes the result reproducible.

## 17. State, Not Journey

Code, tests, specifications and names say what the system is now, not how it got here.

- **Forbidden in identifiers and file names:** phase and version markers (`v2`, `new_`, `old_`, `legacy_`), issue or pull-request numbers, and words such as `temp`, `fix` or `refactored`.
- **Required:** a file named for what it holds, a test named for the behaviour it proves, and the old name gone when something is renamed.
- **The journey lives in** commit messages and pull-request descriptions. No document keeps a log of decisions: a decision changes the document it belongs in.

<!-- lazyspec:begin -->
## 18. Memory Safe, And Visibly So

Debar is memory safe. No input, image, setting, schedule or other process can make it read or write memory it does not own, read memory that changes beneath a shared reference, or behave in a way the language leaves undefined.

- Every crate outside the platform layer forbids unsafe code in its own root, where a reader opening it sees the promise, as well as in the workspace lint table.
- In the platform layer, each unsafe operation lives in one small type whose public interface is safe. The facts it relies on are carried by types (ownership, lifetimes, immutability), never by a caller's care. Each block performs one unsafe operation and states the facts it relies on in a `// SAFETY:` line, and is run under Miri where Miri can run and fuzzed where outside data reaches it.
- Memory shared with the outside, such as a mapped file, is accepted only in a form no other party can change or shorten while it is mapped. Two named exceptions map a compiled image in place where that form rests on the operator's word, each off unless the operator turns it on, and each only under all of its conditions:
  - **An image on overlay whose lower layers the operator vouches for**, such as one baked into a container image: the operator's declaration that every lower layer holding the image is on local storage; Debar's own checks that no one may write the image and that its owner is Debar's user or the administrator; and the image never written in place.
  - **An image in a shared folder written only by the updater**, mapped from a network filesystem whose permission bits are the server's own (NFS, CephFS or Lustre, never SMB, whose bits may come from mount options): the operator's declaration, given to every scanner and to the updater, that only the updater writes the folder and every other host only reads it; the updater never changing a file it has written; the updater removing a replaced image only after a time longer than any scanner may hold it, which a scanner is refused unless it looks for a newer image well within; and Debar's own checks that no one may write the image, that its owner owns its folder, and that no one else may write that folder.
- A dependency's own unsafe code is accepted only when it has been reviewed and the review recorded.

## 19. Whole Solutions, Never Patchwork

A change solves its problem where the problem starts, as one piece of Debar's design, so that a reader finds one story in the code and not a fix layered over it.

- **Patchwork is not done.** That means a special case for the input that showed the problem, a workaround or fallback where a fault shows instead of where it starts, a flag or branch added beside code that is not understood, and unfinished or unchecked work bolted on instead of rebuilt to the design.
- When the design itself is what is wrong, the design is changed where it is stated, in [PRODUCT.md](./PRODUCT.md), [ARCHITECTURE.md](./architecture-overview/ARCHITECTURE.md) or the specifications, and the code follows it.
- **A patch is allowed only when no whole solution exists.** It then has an open issue saying why no whole solution exists and what would remove it, and it is removed when that happens.

## 20. Limits Are Settings

Every bound Debar sets on its own work, on time, memory, sizes, counts or depth, is a configuration option with a default, so the people running Debar choose it for their files and machines.

- A bound is fixed in code only when making it configurable would itself risk security. It is then a requirement in the specifications, and the pull request that fixes it says what that risk is.
- A size that reproduces what a signature observes, such as the length of a reference scanner's buffer, is behaviour (§2), not a limit.
- However many settings this makes, each has a name, a default and a requirement saying what it bounds.
- A setting's name is scoped, `<scope>.<setting>`, so settings that work together share a scope and read together, and it is the same name in every place it is set or shown.
- Every setting is documented in Debar's published documentation with what it does and its default. A setting that bounds a resource is also documented with what it bounds and its measured effect on memory, disk and processor, so people can size Debar to the machine they have.

## Specifications

Requirements live in `*.lazyspec.md`. Read `lazyspec.md` first if there is
one: which files count, and what a requirement in each area is for. A
requirement is a `## ` heading, and its text is its name.

**It is married to a test repeating that text word for word, in the one
file naming the specification and `lazyspec`.** Join them the way this
repository joins words in test names; some languages cannot take a dot:

```
billing.lazyspec.md        ## Refunds Never Exceed What Was Captured
billing.lazyspec.test.ts   describe('Refunds Never Exceed What Was Captured', ..)
test_billing_lazyspec.py   """Refunds Never Exceed What Was Captured"""
billing_lazyspec_test.go   t.Run("Refunds Never Exceed What Was Captured", ..)
```

Most tests marry nothing, and should not: unit and integration tests sit
below the requirements. One specification, one test file - split one that
grows too large and split its tests with it. Where tests already exist,
write the married file anyway: names in an ordinary suite were not
written to be requirements. The old tests stay, marrying nothing.
Untestable? Mark it `## Name <!-- no-test: why -->`.

**Specifications are locked unless you are in `/lazyspec`.** Run
`/lazyspec` to change one, with its tests in the same edit, never beside
unrelated work, and say that you did.

**Write each requirement as soon as you know it** - before the code,
during it, or after. Then leave it alone.

**Before finishing any task, check and report both.** `/lazyspec-validate`
does it for you.

- Every heading you touched is married. Say which are not.
- If you changed what the software does, say whether a requirement
  covers it yet. "Not yet" is fair while experimenting, not in a pull
  request.
<!-- lazyspec:end -->
