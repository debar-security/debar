use crate::settings_table::SettingId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guidance {
    pub when_to_change: &'static str,
    pub how_to_size: &'static str,
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub const fn guidance(id: SettingId) -> Guidance {
    match id {
        SettingId::FileSize => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `limits.file-size` on files you need scanned, such as large installers, disk images or archives; lower it on a host that should not spend time on large files. It is a safety bound: raising it lets a hostile file cost more processor time.",
            how_to_size: "Processor time grows in proportion to the bytes scanned, so pick the largest file or extracted object you need scanned whole and use `debar measure-scan` on files like it to see how long that takes on this machine. It bounds each object, while `limits.scan-size` bounds everything one scan covers, so raising this alone can still leave content skipped; `spill.space` at `auto` grows with both.",
        },
        SettingId::ScanSize => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `limits.scan-size` on archives or documents whose extracted content together is larger than it, as at a mail or upload gateway receiving large archives. It is a safety bound: raising it lets an archive bomb cost more processor time and more spill.",
            how_to_size: "Processor time grows in proportion to the bytes one scan covers, the file and every object extracted from it together; `debar measure-scan` measures that rate on this machine. A scan reads at most `limits.reads-per-scanned-byte` times this from the file, and `spill.space` at `auto` grows with it; at `unbounded` one scan's worst case is unbounded, so any bounded `spill.space` is warned of and that read allowance is gone.",
        },
        SettingId::Files => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `limits.files` on archives or containers holding many members. It is a safety bound: raising it lets a file of many tiny members cost more processor time.",
            how_to_size: "Count the objects your largest legitimate containers hold, the file itself among them. Processor time grows with the objects scanned, and the memory one scan's peak is computed with grows with this at each level up to `limits.depth`, which matters when `memory.budget` is set.",
        },
        SettingId::Depth => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `limits.depth` on content nested deeply, such as an archive inside an archive inside a mail message. It is a safety bound: raising it lets crafted nesting cost more memory.",
            how_to_size: "Choose the deepest nesting your legitimate files reach, counting the file itself as level 0. Each level holds one more object's state, and the memory one scan's peak is computed with grows for each level, by an amount that `memory.type-finds`, `limits.files` and `limits.extra-files` set.",
        },
        SettingId::ScanTime => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `scan-time` on large or complex files you need scanned whole; lower it to cap the time one file can take, as at a gateway or in a serverless function with its own time limit. It is a safety bound: raising it lets a hostile file take more processor time.",
            how_to_size: "It allows the same work on every machine, counted and never read from a clock, so a file reaches it at the same point anywhere and a faster machine finishes sooner; `debar measure-scan` shows how fast this machine scans. Work on extra content counts against `limits.added-scan-time` instead, and signature trust against `limits.certificate-trust-time`, so one scan's work is at most their sum; spilling, reading objects again and signature programs all draw on this one.",
        },
        SettingId::CertificateTrustTime => Guidance {
            when_to_change: "The default suits almost everyone, since a legitimate signature takes a small fraction of it. Lower it to cap the work a file of many or crafted signatures can cost; it matters only while `matching.certificate-trust` is on.",
            how_to_size: "Once it is spent, later executables in the scan are no longer trusted by their signatures and are scanned as any other, with no limit named, so a lower value costs scanning time, never coverage. A scan's processor work is at most this plus `limits.scan-time`, and `limits.added-scan-time` when it has extra content.",
        },
        SettingId::DecodedScriptSize => Guidance {
            when_to_change: "Raise it when results name `decoded-script-size` on web pages whose scripts decode into more than it allows. It is a safety bound: raising it lets a hostile page cost more memory and processor time.",
            how_to_size: "A decoded script is held in memory up to `memory.produced-bytes` and produced again beyond it, so a larger value can raise one scan's memory up to that cap and then costs processor time instead. Choose the largest decoded script you expect legitimate pages to carry.",
        },
        SettingId::VbaModuleSize => Guidance {
            when_to_change: "Raise it when results name `vba-module-size` on Office documents whose macro modules decompress to more than it allows. It is a safety bound: raising it lets a hostile document cost more memory and processor time.",
            how_to_size: "A module's source is held in memory up to `memory.produced-bytes` and decompressed again beyond it, and decompressing counts against `limits.scan-time`. Choose the largest macro module source you expect in legitimate documents.",
        },
        SettingId::RegularExpressionObjectSize => Guidance {
            when_to_change: "Raise it when results are `incomplete` with a finding naming `limits.regular-expression-object-size` on objects you need matched by regular-expression signatures. It is a safety bound: raising it lets a large object cost more processor time.",
            how_to_size: "Processor time grows in proportion to the bytes regular expressions are matched over; `debar measure-scan` measures scanning speed on this machine. How much of a large object is held in memory while it is matched is set by `memory.whole-object-bytes`.",
        },
        SettingId::NormalisedPageSize => Guidance {
            when_to_change: "Raise it when you scan web pages or HTML mail larger than it, which are otherwise not matched through their page without comments, their page without tags or their scripts. It is a safety bound: raising it lets a hostile page cost more memory and processor time.",
            how_to_size: "Normalised views are held in memory up to `memory.produced-bytes` and produced again beyond it, so the cost is processor time once that cap is reached. `limits.page-without-tags-size` must also allow a page for it to be matched without its tags.",
        },
        SettingId::PageWithoutTagsSize => Guidance {
            when_to_change: "Raise it when you scan web pages larger than it that should be matched through their page without tags. It is a safety bound: raising it lets a hostile page cost more processor time.",
            how_to_size: "Processor time grows in proportion to the bytes matched; `debar measure-scan` measures it on this machine. A page is matched this way only when `limits.normalised-page-size` also allows it, so raising this above that setting has no effect.",
        },
        SettingId::NormalisedTextSize => Guidance {
            when_to_change: "Raise it when you scan plain text or scripts larger than it, which are otherwise matched only through their own bytes. It is a safety bound: raising it lets hostile text cost more processor time.",
            how_to_size: "Processor time grows in proportion to the bytes of text normalised; `debar measure-scan` measures it on this machine. Choose the largest text file or script you need matched through its normalised text.",
        },
        SettingId::ModuleOutputs => Guidance {
            when_to_change: "The default is right for almost everyone: a scan that reaches it, ending `incomplete` and naming it, is reading a damaged or hostile file. Raise it only when a legitimate file you trust reaches it.",
            how_to_size: "Each output is held only while it is scanned, so it costs processor time rather than memory. Raising it lets a hostile file make a scan do more work before it ends; it takes no `unbounded`.",
        },
        SettingId::ReadsPerScannedByte => Guidance {
            when_to_change: "Raise it only when legitimate files end `incomplete` naming it. It is a safety bound against a file built to be read over and over; raising it lets such a file cost more processor time.",
            how_to_size: "A scan reads at most this many times `limits.scan-size` from the file, so the total it allows moves with that setting too. With `limits.scan-size` `unbounded` it allows nothing more and nothing less, since there is then no allowance.",
        },
        SettingId::SectionHashBytesPerObjectByte => Guidance {
            when_to_change: "The default is right for almost everyone, since a real Windows program hashes about its own size once; a program that reaches it, naming `section-hash-bytes-per-object-byte`, is built to make hashing costly. Raise it only for a legitimate program that reaches it.",
            how_to_size: "Processor time grows with the bytes hashed, counted by `limits.scan-time`. Hashing that has started runs on within this bound even past `limits.scan-time`, so a higher value lets a crafted program overrun the scan time limit by more; it takes no `unbounded`.",
        },
        SettingId::IconGroupEntries => Guidance {
            when_to_change: "Raise it when results name `icon-group-entries` and you rely on icon signatures matching programs whose first icon group holds more entries. It is a safety bound: raising it lets a hostile program cost more processor time.",
            how_to_size: "Processor time grows in proportion to the entries measured, each decoding the icons it names, all counted by `limits.scan-time`. Memory barely moves: one decoded icon is held at a time and each measured icon keeps a little.",
        },
        SettingId::RtfObjectDataDepth => Guidance {
            when_to_change: "Raise it when results name `rtf-object-data-depth` on RTF documents you need read to their end. It is a safety bound: raising it lets a hostile document hold more memory.",
            how_to_size: "Memory grows in proportion to the groups open at once, each keeping the state of the object it pauses; opening and closing a group is counted by `limits.scan-time`, and it uses no disk. Choose the deepest nesting of groups inside object data your legitimate documents reach.",
        },
        SettingId::RegularExpressionSteps => Guidance {
            when_to_change: "Raise it when results name `regular-expression-steps` and you need those expressions to keep matching in such objects; lower it to give up sooner on searches that run away. It is a safety bound: raising it lets a crafted object cost more processor time.",
            how_to_size: "It bounds the work of one search from one start position, while `limits.scan-time`, which every search counts against, bounds the total. Past it the expression finds no further match in that object, keeping what it already found; with `unbounded`, `limits.regular-expression-instructions-per-step` sets no ceiling and only `limits.scan-time` bounds the search.",
        },
        SettingId::RegularExpressionChoices => Guidance {
            when_to_change: "Raise it when results name `regular-expression-choices` and you need those expressions to keep matching in such objects. It is a safety bound; it cannot be set per request.",
            how_to_size: "Each choice held is an entry of at most 32 bytes, and `limits.regular-expression-stack` bounds all entries together, so the memory of one search stays bounded even at `unbounded`. Past it the expression finds no further match in that object, keeping what it already found.",
        },
        SettingId::RegularExpressionStack => Guidance {
            when_to_change: "Raise it when results name `regular-expression-stack` and you need those expressions to keep matching in such objects; lower it to cap memory. It is a safety bound; it cannot be set per request.",
            how_to_size: "One search holds at most this many entries of at most 32 bytes each, and the memory one scan's peak is computed with grows by the same, which matters when `memory.budget` is set. Past it the expression finds no further match in that object, keeping what it already found.",
        },
        SettingId::RegularExpressionInstructionsPerStep => Guidance {
            when_to_change: "The default, `unbounded`, suits almost everyone: each step then allows as many instructions as the expression's own program holds. Lower it to cap the work large expressions can do from one start position.",
            how_to_size: "From one start position a search runs at most about `limits.regular-expression-steps` times the lesser of this and its program's size, so only programs of at least this many instructions are affected. Past it the expression finds no further match in that object, naming `regular-expression-instructions-per-step`; with `limits.regular-expression-steps` `unbounded` it sets no ceiling.",
        },
        SettingId::WholeObjectBytes => Guidance {
            when_to_change: "Lower it on a host short of memory; raise it when results name `scan-time` on large objects that regular expressions and byte comparisons read again and again. It cannot be set per request.",
            how_to_size: "One scan's peak memory grows by up to this amount; a lower value reads larger objects again as matching needs them, which costs processor time counted by `limits.scan-time`. Detections are the same at any value in scans that reach no limit. At `unbounded` an object is held whole, up to `limits.file-size`, and `memory.budget` cannot be set.",
        },
        SettingId::SecondPassPrograms => Guidance {
            when_to_change: "The default suits almost everyone. Lower it to save memory on a small host, at the cost of slower scans of objects that arm many signatures; it cannot be set per request.",
            how_to_size: "The second pass's index grows in proportion to this, and so does the memory one scan's peak is computed with. Past it the second pass searches every signature instead, which costs processor time, never detections.",
        },
        SettingId::WaitingCandidates => Guidance {
            when_to_change: "Raise it when results name `waiting-candidates`, since a signature that needed a candidate given up can go undetected; lower it to save memory. It cannot be set per request.",
            how_to_size: "Each waiting or held candidate takes up to about 320 bytes, so one scan's peak memory grows by up to that many bytes times this; a lower value costs no processor time or disk. At `unbounded` as many wait as a file's signatures produce, and `memory.budget` cannot be set.",
        },
        SettingId::HeldTypeFinds => Guidance {
            when_to_change: "Raise it when results name `type-finds` on files holding many marks of embedded content, such as self-extracting archives; lower it to save memory. It cannot be set per request.",
            how_to_size: "Each held find takes up to about 96 bytes, and the object and each level it nests in, up to `limits.depth`, hold their own, so one scan's peak memory grows by that times this at each level; it costs no processor time or disk. With `limits.files` unbounded, finds within that count also count here; at `unbounded`, `memory.budget` cannot be set.",
        },
        SettingId::ProducedBytes => Guidance {
            when_to_change: "Set it for the memory your machine can give each scan: lower on a small container or host, higher where memory is plentiful and you would rather not spill. Raise it when results name `scan-time` on files that spill, since reading back from the spill counts against that limit.",
            how_to_size: "One scan's peak memory grows by up to this amount, times the scans running at once (`threads.scans`); content beyond it is sealed into the spill in `spill.directory`, within `spill.space`, which costs disk and processor time but no detections. At `unbounded` produced content stays in memory, bounded only by `limits.file-size` and `limits.scan-size`, nothing spills, and `memory.budget` cannot be set.",
        },
        SettingId::ReadAhead => Guidance {
            when_to_change: "Raise it when scans that spill read the same content back many times and reach `scan-time`; keep it low where memory is tight. It matters only for scans that spill, and cannot be set per request.",
            how_to_size: "It takes 4MiB to 1GiB. One scan's peak memory grows by up to this amount, with a little bookkeeping per 4KiB page, but only once it reads back from its spill; a smaller value opens pages again, each counting against `limits.scan-time`. It never changes what a scan sees.",
        },
        SettingId::SignatureTrust => Guidance {
            when_to_change: "The default suits almost everyone, being far above what the signed Windows executables measured needed. Raise it only when executables you expect to be trusted by their signatures are not, with this limit named.",
            how_to_size: "It is memory held only while one signature is judged, a little over 1 KiB for each distinct certificate the signature embeds. A signature that does not fit does not trust its executable, which is then scanned as any other.",
        },
        SettingId::RegeneratedReading => Guidance {
            when_to_change: "Raise it when results name `regenerated-reading-memory` on large OLE2 documents, ZIP archives with many members or mail messages with many parts; content past what fits is not scanned. It cannot be set per request.",
            how_to_size: "One scan's peak memory grows by up to this amount, beside `memory.produced-bytes`. Size it for your largest such containers: an OLE2 document needs a bit for each sector and directory entry and its tables, a ZIP archive its list of members, a mail message its plan of parts.",
        },
        SettingId::Decoder => Guidance {
            when_to_change: "Raise it when results name `decoder`, as for a RAR archive made with a dictionary larger than the default holds, a 7z archive with a large header, or a large packed executable. The default holds every standard xz preset's dictionary and the RAR 5 writers' default dictionaries; raising it lets a hostile archive claim more memory.",
            how_to_size: "It is one allowance for the whole scan, nesting included, so one scan's peak memory grows by up to this amount, independent of `memory.produced-bytes`. For a RAR 5 archive raise it to at least the archive's dictionary, and more for solid files whose window grows; it takes no `unbounded`, and a value too large is refused with the largest it takes.",
        },
        SettingId::ExtraSize => Guidance {
            when_to_change: "Raise it when results name `extra-size` on files whose extra content, what Debar scans beyond what the format's own scanner does (listed in `docs/beyond-the-reference.md`), does not fit; lower it to save memory. It cannot be set per request.",
            how_to_size: "It is memory only: one scan's peak grows by up to this amount, beside `memory.produced-bytes`, and extra content never spills to disk. Its processor time is bounded by `limits.added-scan-time`; it takes no `unbounded`.",
        },
        SettingId::ExtraFiles => Guidance {
            when_to_change: "Raise it when results name `extra-files` on files holding many objects of extra content. Set it to 0 to scan no extra content, which names `extra-files` and leaves such files not wholly scanned.",
            how_to_size: "Processor time grows with the objects scanned, within `limits.added-scan-time`. Extra objects count against this and `limits.depth`, never `limits.files`, and the memory one scan's peak is computed with grows with this at each level; it takes no `unbounded`.",
        },
        SettingId::AddedScanTime => Guidance {
            when_to_change: "Raise it when results name `added-scan-time` on files with extra content you need scanned whole; lower it to cap the extra time such files can take. It is a safety bound: raising it lets a hostile file take more processor time.",
            how_to_size: "It is counted apart from `limits.scan-time`, so a scan with extra content can take up to this much longer than `limits.scan-time` alone allows; the work allowed is the same on every machine. It takes no `unbounded`.",
        },
        SettingId::SolidBlocksKept => Guidance {
            when_to_change: "The default holds the largest folder a supported format allows, so few need to change it. Lower it to cap the content a scan keeps for solid 7z and CAB archives, accepting that files of a larger folder are left unscanned, naming `solid-blocks-kept`.",
            how_to_size: "The content one scan keeps grows by up to this amount, in memory up to `memory.produced-bytes` and in the spill beyond it, so it bears on `spill.space` at `auto`. A lower value costs no processor time; it only leaves files unscanned.",
        },
        SettingId::EveryMatch => Guidance {
            when_to_change: "Turn it on when you need every detection a file has, such as for reporting or triage, rather than only knowing that it is detected.",
            how_to_size: "Off, a file's scan stops at its first strong detection and that one is reported; on, the scan continues and lists every detection. The verdict is the same either way.",
        },
        SettingId::PotentiallyUnwanted => Guidance {
            when_to_change: "Turn it on where policy treats potentially unwanted content, such as adware or tools often misused, as something to report.",
            how_to_size: "On, signatures for potentially unwanted content are reported as well; off, they are not. With `matching.heuristic-precedence` on, such a detection also ends the file's scan when found.",
        },
        SettingId::HeuristicPrecedence => Guidance {
            when_to_change: "Turn it on when a potentially unwanted detection should settle a file as firmly as any other, ending its scan when found.",
            how_to_size: "On, a potentially unwanted detection is reported as a strong one, so the scan stops there; off, it is reported as potentially unwanted. It affects only potentially unwanted detections, such as those `matching.potentially-unwanted` reports.",
        },
        SettingId::RawOnly => Guidance {
            when_to_change: "Leave it off to protect systems. Turn it on only for a quick pass that matches each object's raw bytes, such as checking a signature against raw content.",
            how_to_size: "On, each object is typed and its raw bytes matched once, with no format module, no object found inside it and no other pass, so anything visible only once decompressed, decoded or extracted is not matched.",
        },
        SettingId::CertificateValidityTime => Guidance {
            when_to_change: "Change it when a verdict must not change from one day to the next because a signer's certificate expired, such as when you compare results over time or need the same verdict on every run. It cannot be set per request.",
            how_to_size: "`scan-time`, the default, checks validity at the time each scan runs. `databases` uses the newest build time the loaded signed databases record, so verdicts move only with updates; a fixed moment, in RFC 3339 or as seconds since 1970-01-01T00:00:00Z, gives the same verdict for the same file, databases and settings on every run.",
        },
        SettingId::CertificateTrust => Guidance {
            when_to_change: "Turn it off if you would rather scan every file than rely on a signing key staying out of the wrong hands, or want each verdict to depend on the file's content alone.",
            how_to_size: "On, a Windows executable whose signature verifies through a trusting certificate rule is reported trusted and not scanned; off, it is scanned as any other, which costs scanning time, while blocking certificate rules still detect. A request may turn it off but never on where the process has it off.",
        },
        SettingId::ProgramWork => Guidance {
            when_to_change: "Raise it when results name `program-work` and you need the signature programs that reached it to finish. It is a safety bound: raising it lets a hostile file make one program run cost more processor time.",
            how_to_size: "It bounds one run of one signature program; all of a scan's runs together are bounded by `limits.scan-time`, which counts one unit for every 3 of program work. A run that reaches it reports nothing, so a lower value can miss detections those programs make.",
        },
        SettingId::ProgramState => Guidance {
            when_to_change: "Raise it when results name `program-state` and you need the signature programs that reached it to run. It cannot be set per request.",
            how_to_size: "One scan's peak memory grows by up to this amount while a run holds it, and by nothing once the run ends; runs never overlap within a scan. Setting up a run's state counts as program work, so `limits.program-work` and `limits.scan-time` also bound it.",
        },
        SettingId::ProgramBuffers => Guidance {
            when_to_change: "Raise it when results name `program-buffers`, or when you raise `limits.file-size` far above its default, since the default is sized for the official databases' programs on objects up to the default file size. It cannot be set per request.",
            how_to_size: "Buffer pages are held within `memory.produced-bytes` and sealed into the scan's spill beyond it, so this counts toward `spill.space` at `auto`; making a buffer counts as program work. It takes no `unbounded`, and a buffer larger than `limits.file-size` is never given.",
        },
        SettingId::Programs => Guidance {
            when_to_change: "Leave it on. Turn it off only if signature programs must not run on this host, accepting that every file that would have run one is left not wholly scanned.",
            how_to_size: "Off, no signature program runs, and each one that would have is named as not scanned with cause `setting`, so a file with nothing detected is `incomplete`. A file trusted by a false-positive hash stays trusted.",
        },
        SettingId::UnsignedPrograms => Guidance {
            when_to_change: "Turn it on when you load signature programs as files outside their publisher's signed containers, such as your own in `update.own-databases`, and want them to run.",
            how_to_size: "On, such programs run like signed ones, so turn it on only for program files you trust; off, each is named as not scanned with cause `setting`, naming this setting.",
        },
        SettingId::PictureMemory => Guidance {
            when_to_change: "Raise it when results name `picture` on large PNG or GIF pictures that image fuzzy hash signatures should test; lower it to cap memory. It cannot be set per request.",
            how_to_size: "One scan's peak memory grows by up to this amount while a picture is decoded: a streamed picture needs about 60 bytes per pixel of its width, and one held whole, such as an interlaced picture, one byte per pixel. Decoding is charged to `limits.scan-time` before it starts.",
        },
        SettingId::PictureHashes => Guidance {
            when_to_change: "Leave it on while your databases hold image fuzzy hash signatures. Turning it off saves decoding pictures, but leaves files holding pictures those signatures could test not wholly scanned.",
            how_to_size: "On, PNG and GIF pictures are decoded to compute their fingerprints, within `memory.picture`; off, none is decoded and each picture a loaded signature could test is named as not scanned with cause `setting`.",
        },
        SettingId::MatchingState => Guidance {
            when_to_change: "Raise it when `debar scan` refuses an image needing more matching state than this, or when a newly published image is not used for the same reason, as after adding signature sources. Set it where the process starts; it takes effect at restart and cannot be set per request.",
            how_to_size: "The refusal names what the image needs; set at least that, with room for the databases to grow. One scan's peak memory grows by up to this amount; it never changes what a scan sees.",
        },
        SettingId::MemoryBudget => Guidance {
            when_to_change: "Set it on a host or container with a fixed amount of memory, so that scans running at once wait their turn instead of exhausting it. Set it where the process starts; it takes effect at restart and cannot be set per request.",
            how_to_size: "Give it at least one scan's peak, which is computed from the effective settings: `debar settings` refuses a value below it, naming both amounts, and refuses any value while a setting the peak counts, such as `memory.produced-bytes` or `memory.whole-object-bytes`, is `unbounded`. A budget of a few peaks lets that many scans run at once, up to `threads.scans`; leave room beside it for what the process holds once ready.",
        },
        SettingId::EmbeddedExecutableSize => Guidance {
            when_to_change: "Raise it when results name `embedded-executable-size` on files holding Windows executables with more bytes after their start than it allows. It is a safety bound: raising it lets a hostile file cost more processor time.",
            how_to_size: "Processor time grows in proportion to the bytes scanned; `debar measure-scan` measures it on this machine. An executable past it is still scanned as part of the file holding it, only not as an object of its own.",
        },
        SettingId::OutputFormat => Guidance {
            when_to_change: "Set it when the default `auto` does not choose what you want, such as text while you pipe results to a pager, or JSON Lines in a terminal.",
            how_to_size: "`json-lines` writes one JSON object per line, for programs to read; `text` writes one line per file, for a person; `auto` writes text to a terminal and JSON Lines otherwise. Either costs about the same and neither changes what is scanned.",
        },
        SettingId::ScansAtOnce => Guidance {
            when_to_change: "Lower it in a container or on a host whose processors or memory are shared with other work, or when too many open files are refused; `auto` uses every core this process may use. Set it where the process starts; it takes effect at restart.",
            how_to_size: "Each scan running at once holds its own scan memory and one processor, and twice this many files are held open, besides the walk's directories; at most 4096. It never changes a result, only the order results are written in; with `memory.budget` set, scans also wait for memory.",
        },
        SettingId::WalkDepth => Guidance {
            when_to_change: "Raise it when `debar scan` gives error records naming `walk.depth` for directories deeper than it in trees you need scanned.",
            how_to_size: "Each level a walk holds open costs two open file descriptors and a directory buffer of a few KiB, so the open-file limit of the process bounds how deep you can go. Choose the deepest directory level your trees reach below the paths you name.",
        },
        SettingId::SpillDirectory => Guidance {
            when_to_change: "Change it when the default is not on a filesystem with room for what scans spill, such as a serverless function or container whose writable temporary space is elsewhere. Set it where the process starts; it takes effect at restart.",
            how_to_size: "Choose a directory on disk with room for what scans spill at once: where it is kept in memory, as `/tmp` often is, the spill takes memory beside the scans' own. It must be one no other user can rearrange: owned by Debar's user or the administrator, sticky if others may write it, and named with no symbolic link or `..` in its path.",
        },
        SettingId::SpillSpace => Guidance {
            when_to_change: "Lower it where disk for spilling is scarce, as in a serverless function or small container, accepting that content past it is left unscanned, naming `spill-space`; `debar scan` and `debar settings` warn when it is below one scan's worst case, or above the free space in `spill.directory`.",
            how_to_size: "`auto`, the default, is one scan's worst case, so it never refuses content: what one scan can keep, set by `limits.scan-size`, `limits.file-size`, `limits.depth`, `limits.solid-blocks-kept` and `limits.program-buffers`, less what `memory.produced-bytes` holds in memory; lowering those, or raising `memory.produced-bytes`, lowers it. It counts in steps of 16MiB of content, and `spill.directory` needs room for it for each scan that can spill at once; a lower value costs no processor time.",
        },
        SettingId::SpillMode => Guidance {
            when_to_change: "There is nothing to change: it takes only `temp-file`.",
            how_to_size: "At `temp-file`, content `memory.produced-bytes` cannot hold is sealed into the scan's spill in `spill.directory`, within `spill.space`, and produced once.",
        },
        SettingId::ImagePath => Guidance {
            when_to_change: "Change it when the image should live elsewhere than the default, such as on a volume scanners on the same node share, or in a folder declared with `image.shared-folder-written-only-by-updater`. Set it where the process starts; it takes effect at restart.",
            how_to_size: "It must be on the same filesystem as `update.directory`, in a folder only this user may write; `debar update` publishes there and `debar scan` maps it unless told another path. The image takes about twice its databases' size on disk, shared with its generation.",
        },
        SettingId::UpdateDirectory => Guidance {
            when_to_change: "Change it when the default is not on the filesystem of `image.path`, or lacks room for the generations you keep. Set it where the process starts; it takes effect at restart.",
            how_to_size: "It must be owned by this user and writable by no other, and serves one `image.path`. Give it room for each generation kept, its image and the databases that changed (see `update.keep-previous`), plus an update's downloads and twice `update.image-size`, without which an update refuses to start.",
        },
        SettingId::OwnDatabases => Guidance {
            when_to_change: "Set it when you have signature files of your own, unsigned, to compile beside the publisher's databases; it is the only place they are taken from.",
            how_to_size: "Choose a folder owned by this user and writable by no other. Each file is read whole, up to `update.download-size`, and copied into each generation; a change to it alone publishes a new generation at the next update. Signature programs among them run only with `matching.unsigned-programs` on.",
        },
        SettingId::MinimumVersions => Guidance {
            when_to_change: "Set it when you need `debar update` never to take a database older than a version you know, such as after a source served a bad or old release.",
            how_to_size: "Give the lowest version of each database you will accept; the update also refuses anything below the version the current generation holds and the one this release was tested with. It costs nothing; it only refuses.",
        },
        SettingId::MaxAge => Guidance {
            when_to_change: "When updates are refused as too old, find out why your source stopped advancing before raising it. Raise it on a host whose databases arrive at long intervals, such as an air-gapped one, and use `unbounded` only to take a frozen set on purpose.",
            how_to_size: "Choose the oldest set you would rather scan with than keep the one in use, judged by when its publisher signed it; allow for how often your source is refreshed. It costs nothing; it only refuses.",
        },
        SettingId::CompileMemory => Guidance {
            when_to_change: "Raise it when an update fails because the compile reached it, as after adding databases or sources. Lower it only on an updater host that cannot give that much, checking that the compile still succeeds. It is set where `debar update` starts.",
            how_to_size: "It is the memory the compiler's own process may reserve, given back when the compile ends; the compile of the official databases reserves most of the default. Only the host running `debar update` needs it, never the scanners.",
        },
        SettingId::CompileTime => Guidance {
            when_to_change: "Raise it when an update fails because the compile ran out of time, as on a slow or busy updater host, or after adding databases. It is set where `debar update` starts.",
            how_to_size: "The compile takes processor time in proportion to the databases' signatures; time an update by hand on the host that runs it and leave a good margin above that.",
        },
        SettingId::DownloadSize => Guidance {
            when_to_change: "Raise it when an update fails because a source folder or mirror holds more than it allows, as after adding databases. It is a safety bound against a source that serves without end.",
            how_to_size: "Choose a value above the total size of every file one source holds, with room for growth. Each file taken is held in memory while it is verified, and `update.disk-space` at `auto` grows with it; it also caps each file in `update.own-databases`.",
        },
        SettingId::DownloadTime => Guidance {
            when_to_change: "Raise it when updates fail for time over a slow link or a slow shared filesystem; lower it to give up sooner on a source that stalls.",
            how_to_size: "Allow the time one source folder takes to list and read, or one mirror to download, every file together on your slowest day. A read still blocked when it is reached keeps one thread until it returns, but the update fails and releases its locks.",
        },
        SettingId::Mirrors => Guidance {
            when_to_change: "Set it when you run your own mirror serving the output of the publisher's mirroring tool, typically one per site for many hosts. With none, `debar update` needs `--from FOLDER`.",
            how_to_size: "List the mirrors in the order to try them, over HTTP or HTTPS; every database is verified by its publisher's signature, so HTTP is allowed. Each is tried `update.attempts` times, each attempt within `update.download-size` and `update.download-time`.",
        },
        SettingId::Proxy => Guidance {
            when_to_change: "Set it when the updater can reach your mirrors only through an HTTP proxy.",
            how_to_size: "Name the proxy by its scheme, host and port. If it needs a user and password, put them as one `user:password` line in `proxy-credentials` in `update.directory`, readable and writable by no other user; the proxy must then be reached over https:// or on this machine, or the update is refused at start.",
        },
        SettingId::Attempts => Guidance {
            when_to_change: "Raise it when a mirror fails now and then and you would rather retry it than move on; lower it to move to the next mirror sooner.",
            how_to_size: "Each attempt takes at most `update.download-time` and `update.download-size`, so the worst time on one mirror is this many times `update.download-time`.",
        },
        SettingId::ConnectTimeout => Guidance {
            when_to_change: "Raise it when updates fail to connect over a slow network or with slow name resolution; lower it to give up sooner on a mirror or proxy that does not answer.",
            how_to_size: "Allow the time resolving a mirror's or proxy's name and connecting to it takes on your slowest day. A name still resolving when it is reached keeps one thread until it returns.",
        },
        SettingId::ReceiveTimeout => Guidance {
            when_to_change: "Raise it when downloads over a very slow or intermittent link are ended as stalled; lower it to move on sooner from a mirror that stalls.",
            how_to_size: "It is how long a download may receive less than one byte a second before the attempt fails and the next is made. It costs nothing; it only ends a stalled download.",
        },
        SettingId::DiskSpace => Guidance {
            when_to_change: "The default `auto` suits almost everyone. Set a size when the staging folder's filesystem has less room than `update.download-size` plus `update.image-size`.",
            how_to_size: "`auto` is `update.download-size` plus `update.image-size`, the downloads plus one image; a smaller value fails an update that needs more. The staging folder is removed when the update ends.",
        },
        SettingId::ImageSize => Guidance {
            when_to_change: "Raise it when an update fails because the compiled image would be larger than it, as after adding databases or sources.",
            how_to_size: "Choose a value above the image your databases compile to, with room for growth. An update needs room for its downloads and twice this; where scanners copy the image before mapping it, keep it no larger than `image.largest-copied`, or an image the update accepts could be refused at start.",
        },
        SettingId::KeepPrevious => Guidance {
            when_to_change: "Raise it to keep more earlier generations for your own recovery from a bad update; lower it to save disk.",
            how_to_size: "Each generation kept holds its image and the databases that changed, in `update.directory`. Going back is your infrastructure's job: put a kept generation's image back at `image.path` with your update timer paused.",
        },
        SettingId::ProgramProofValues => Guidance {
            when_to_change: "Raise it when scans name signature programs as left unrun because the compiler could not prove them inert. It applies at the next update.",
            how_to_size: "It costs about 40 bytes for each known value held, for one program at a time, within `update.compile-memory`; it costs scanners nothing.",
        },
        SettingId::ProgramProofSteps => Guidance {
            when_to_change: "Raise it when scans name signature programs as left unrun because the compiler could not prove them inert within its steps. It applies at the next update.",
            how_to_size: "It costs compile processor time in proportion to each program's instructions, within `update.compile-time`, and no memory beyond `update.program-proof-values`; it costs scanners nothing.",
        },
        SettingId::ProgramProofDatabaseSteps => Guidance {
            when_to_change: "Raise it when scans name signature programs as left unrun because one database file's proofs together ran out of steps. It applies at the next update.",
            how_to_size: "It costs compile processor time, at most a few seconds a database file at the default, within `update.compile-time`, and no memory beyond `update.program-proof-values`; it costs scanners nothing.",
        },
        SettingId::ConfinementRequired => Guidance {
            when_to_change: "Leave it on. Turn it off only on a system that cannot confine Debar (Linux without Landlock and seccomp, or any other system), accepting that a crafted file or database that exploits a parser could reach anything this user can. Set it where the process starts.",
            how_to_size: "On, `debar scan` refuses to start and `debar update` refuses to compile where the system cannot confine them. Off, each runs unconfined: the scan logs what the system lacks and each result says `unconfined`, and the update says its compile ran unconfined.",
        },
        SettingId::ImageCopyDirectory => Guidance {
            when_to_change: "Change it when the image sits on overlay or a network or user-space filesystem, as in many containers, and the default lacks room for a copy. Set it where the process starts.",
            how_to_size: "It must be on ext2, ext3 or ext4, XFS, Btrfs, F2FS, ZFS, tmpfs or overlay, with room for one copy of the image for each Debar process using one, and a second while a newer image is taken. To avoid copying at all, bind-mount the image's directory from a local host filesystem, or see `image.map-overlay-in-place` and `image.shared-folder-written-only-by-updater`.",
        },
        SettingId::ImageLargestCopied => Guidance {
            when_to_change: "Raise it when start is refused because the image is larger than it; lower it to cap the space and start time copying can take. Set it where the process starts.",
            how_to_size: "Keep it at least `update.image-size`, so any image an update accepts can be copied. Each process that copies the image takes up to this much space in `image.copy-directory`, and copying adds time in proportion to the image's size at each start; it takes no `unbounded` and at most 1 TiB.",
        },
        SettingId::ImageMapOverlayInPlace => Guidance {
            when_to_change: "Turn it on for an image baked into a container image on local storage, where its directory cannot be bind-mounted from the host, to skip the copy at each start. Set it where the process starts.",
            how_to_size: "Turn it on only if every lower layer holding the image is on local storage: Debar cannot check this, and a layer on a network or user-space filesystem could change or shorten the image while it is in use. Off, the image is copied at each start, costing one copy's time and space in `image.copy-directory`.",
        },
        SettingId::ImageCheckInterval => Guidance {
            when_to_change: "Lower it so running scanners take new signatures sooner after an update; raise it, or set `unbounded` to look only when a program built on Debar asks, to look less often. Set it where the process starts.",
            how_to_size: "It is how long a running scanner can go on with an older image after a newer one is published; each look reads the identity of one file. With `image.shared-folder-written-only-by-updater` on it must be at most a tenth of `update.keep-replaced-images-for`, or Debar refuses to start.",
        },
        SettingId::SharedImageFolder => Guidance {
            when_to_change: "Turn it on when one updater publishes the image to a shared folder on NFS (such as Amazon EFS), CephFS or Lustre, written only by `debar update` as one user and only read by every other host, so scanners map it in place with no copy. Set it where the process starts.",
            how_to_size: "Turn it on only if the declaration is true: Debar cannot check it, and another writer could change or shorten the image while scanners map it. Mount the folder read-only on scanning hosts; the image's owner must own its folder, which no other user or group may write, and `image.check-interval` must be at most a tenth of `update.keep-replaced-images-for`.",
        },
        SettingId::KeepReplacedImagesFor => Guidance {
            when_to_change: "Raise it when scanners on other hosts may keep a replaced image longer than it, through long scans or rare looks for a newer image; it has effect only with `image.shared-folder-written-only-by-updater` on. Set it where the process starts.",
            how_to_size: "It takes no less than 15min and must be at least ten times `image.check-interval`; give it more than a scanner's longest scan plus its time to look for a newer image. Each generation kept for it holds its image in the shared folder, so it costs disk; `unbounded` removes nothing by time.",
        },
    }
}
