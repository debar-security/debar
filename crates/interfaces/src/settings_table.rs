use debar_scan::{
    DEFAULT_DEEPEST_LEVEL, DEFAULT_DEEPEST_RTF_OBJECT_DATA, DEFAULT_LARGEST_DECODER_HISTORY,
    DEFAULT_LARGEST_EMBEDDED_EXECUTABLE, DEFAULT_LARGEST_FILE, DEFAULT_LARGEST_PICTURE,
    DEFAULT_LARGEST_PROGRAM_STATE, DEFAULT_LARGEST_SCAN, DEFAULT_LARGEST_SOLID_BLOCKS,
    DEFAULT_LONGEST_ADDED_SCAN, DEFAULT_LONGEST_CERTIFICATE_TRUST, DEFAULT_LONGEST_PROGRAM_TIME,
    DEFAULT_LONGEST_SCAN, DEFAULT_MOST_DECODED_SCRIPT_BYTES, DEFAULT_MOST_EXECUTABLE_IMPORTS,
    DEFAULT_MOST_EXTRA_BYTES_HELD, DEFAULT_MOST_EXTRA_FILES, DEFAULT_MOST_FILES,
    DEFAULT_MOST_HELD_FOR_RESULTS, DEFAULT_MOST_ICON_GROUP_ENTRIES,
    DEFAULT_MOST_PRODUCED_BYTES_HELD, DEFAULT_MOST_PROGRAM_BUFFER_BYTES, DEFAULT_MOST_PROGRAM_WORK,
    DEFAULT_MOST_REGENERATED_READING_MEMORY, DEFAULT_MOST_SIGNATURE_TRUST_MEMORY,
    DEFAULT_MOST_UNCOUNTED_MODULE_OUTPUTS, DEFAULT_READS_OF_EACH_COUNTED_BYTE,
    DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE, LARGEST_DECODER_HISTORY_TAKEN,
    MOST_EXTRA_BYTES_HELD_TAKEN, ReadAhead,
};

use debar_matching::{
    DEFAULT_HELD_TYPE_FINDS, DEFAULT_LIVE_CHOICES, DEFAULT_MATCHING_STATE_BYTES,
    DEFAULT_SECOND_PASS_PROGRAMS, DEFAULT_STACK_ENTRIES, DEFAULT_STEPS_PER_START,
    DEFAULT_WAITING_CANDIDATES, DEFAULT_WHOLE_OBJECT_BYTES,
};

use debar_image::{DEFAULT_PROGRAM_PROOF_DATABASE_STEPS, DEFAULT_SECURITY_CATALOGUE_STEPS};

use crate::following::Taken;
use crate::setting_values::{Amount, Kind, Level, OutputFormat};
use crate::settings_guidance::{Guidance, guidance};

const RTF_OBJECT_DATA_DEPTH_SIZING: &str = "memory: each group open inside object data keeps the state of the object it pauses, about 120 bytes; so the default allows about 8 MB a document; processor: opening and closing a group is constant work, counted by `limits.scan-work` with the rest of the document; disk: none";

pub const DEFAULT_SPILL_DIRECTORY: &str = debar_scan::DEFAULT_SPILL_DIRECTORY;
pub const DEFAULT_IMAGE_PATH: &str = "/var/lib/debar/image";
pub const DEFAULT_UPDATE_DIRECTORY: &str = "/var/lib/debar/updates";
pub const DEFAULT_MAX_AGE_MILLISECONDS: u64 = 3 * 24 * 60 * 60 * 1000;
pub const DEFAULT_COMPILE_MEMORY: u64 = 5 << 30;
pub const LARGEST_COMPILE_MEMORY: u64 = 1 << 40;
pub const DEFAULT_COMPILE_TIME_MILLISECONDS: u64 = 10 * 60 * 1000;
pub const DEFAULT_IMAGE_CHECK_INTERVAL_MILLISECONDS: u64 = 5 * 1000;
pub const DEFAULT_DOWNLOAD_SIZE: u64 = 512 << 20;
pub const LARGEST_DOWNLOAD_SIZE: u64 = 64 << 30;
pub const DEFAULT_DOWNLOAD_TIME_MILLISECONDS: u64 = 10 * 60 * 1000;
pub const DEFAULT_ATTEMPTS: u64 = 3;
pub const DEFAULT_CONNECT_TIMEOUT_MILLISECONDS: u64 = 30 * 1000;
pub const DEFAULT_RECEIVE_TIMEOUT_MILLISECONDS: u64 = 60 * 1000;
pub const DEFAULT_IMAGE_SIZE: u64 = 2 << 30;
pub const DEFAULT_KEEP_PREVIOUS: u64 = 1;
pub const DEFAULT_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS: u64 = 6 * 60 * 60 * 1000;
pub const LEAST_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS: u64 = 15 * 60 * 1000;
pub const CHECKS_WITHIN_THE_KEEP_TIME: u32 = 10;
pub const LARGEST_IMAGE_SIZE: u64 = 1 << 40;
pub const DEFAULT_IMAGE_COPY_DIRECTORY: &str = debar_platform::mapped_file::DEFAULT_COPY_DIRECTORY;
pub const DEFAULT_LARGEST_IMAGE_COPIED: u64 = debar_platform::mapped_file::DEFAULT_LARGEST_COPIED;
const LARGEST_IMAGE_COPIED_TAKEN: u64 = 1024 * 1024 * 1024 * 1024;
const MOST_PROGRAM_BUFFER_BYTES_TAKEN: u64 = 1 << 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Scope {
    Image,
    Limits,
    Memory,
    Matching,
    Output,
    Spill,
    Threads,
    Walk,
    Update,
    Confinement,
}

impl Scope {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Limits => "limits",
            Self::Memory => "memory",
            Self::Matching => "matching",
            Self::Output => "output",
            Self::Spill => "spill",
            Self::Threads => "threads",
            Self::Walk => "walk",
            Self::Update => "update",
            Self::Confinement => "confinement",
        }
    }

    #[must_use]
    pub const fn changes_results(self) -> bool {
        match self {
            Self::Limits | Self::Memory | Self::Matching | Self::Walk => true,
            Self::Output
            | Self::Spill
            | Self::Threads
            | Self::Image
            | Self::Update
            | Self::Confinement => false,
        }
    }

    #[must_use]
    pub const fn reaches_the_scan_core(self) -> bool {
        match self {
            Self::Limits | Self::Memory | Self::Matching => true,
            Self::Output
            | Self::Spill
            | Self::Threads
            | Self::Walk
            | Self::Image
            | Self::Update
            | Self::Confinement => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingId {
    FileSize,
    ScanSize,
    Objects,
    Depth,
    ScanWork,
    CertificateTrustWork,
    DecodedScriptSize,
    RegularExpressionObjectSize,
    NormalisedPageSize,
    PageWithoutTagsSize,
    NormalisedTextSize,
    ExcessContainerRecords,
    ReadsPerScannedByte,
    SectionHashBytesPerObjectByte,
    IconGroupEntries,
    ExecutableImports,
    RtfObjectDataDepth,
    RegularExpressionSteps,
    RegularExpressionChoices,
    RegularExpressionStack,
    WholeObjectBytes,
    SecondPassPrograms,
    WaitingCandidates,
    HeldTypeFinds,
    ResultsMemory,
    ProducedBytes,
    ReadAhead,
    CertificateTrustMemory,
    ContainerReading,
    Decoder,
    ExtraContent,
    ExtraContentObjects,
    ExtraContentWork,
    DecodedSolidArchiveSize,
    EveryMatch,
    PotentiallyUnwanted,
    HeuristicPrecedence,
    RawOnly,
    CertificateValidityTime,
    CertificateTrust,
    ProgramWork,
    AllProgramsWork,
    ProgramState,
    ProgramBuffers,
    Programs,
    UnsignedPrograms,
    PictureOrScript,
    PictureHashes,
    MatchingState,
    MemoryBudget,
    EmbeddedExecutableSize,
    OutputFormat,
    ScansAtOnce,
    WalkDepth,
    WalkEntries,
    WalkOneFilesystem,
    WalkFollowFileLinks,
    WalkFollowDirectoryLinks,
    WalkExclude,
    SpillDirectory,
    SpillSpace,
    SpillCheckAtStart,
    ImagePath,
    UpdateDirectory,
    OwnDatabases,
    MinimumVersions,
    OptionalDatabases,
    MaxAge,
    CompileMemory,
    CompileTime,
    DownloadSize,
    DownloadTime,
    Mirrors,
    Proxy,
    Attempts,
    ConnectTimeout,
    ReceiveTimeout,
    ImageSize,
    KeepPrevious,
    ProgramProofDatabaseSteps,
    SecurityCatalogueSteps,
    SkipUnsupportedSignatures,
    AllowExpiredDatabaseCertificates,
    ConfinementRequired,
    ImageCopyDirectory,
    ImageLargestCopied,
    ImageMapOverlayInPlace,
    ImageCheckInterval,
    SharedImageFolder,
    KeepReplacedImagesFor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Bound {
    Ceiling {
        bounds: &'static str,
        sizing: &'static str,
    },
    Grant {
        grants: &'static str,
    },
    NotABound,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerRequest {
    Allowed,
    NotAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applies {
    Live,
    AtRestart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    pub id: SettingId,
    pub scope: Scope,
    pub setting: &'static str,
    pub kind: Kind,
    pub does: &'static str,
    pub bound: Bound,
    pub per_request: PerRequest,
    pub applies: Applies,
}

impl Setting {
    #[must_use]
    pub fn name(&self) -> String {
        name_in(self.scope, self.setting)
    }

    #[must_use]
    pub const fn guidance(&self) -> Guidance {
        guidance(self.id)
    }

    #[must_use]
    pub const fn changes_results(&self) -> bool {
        (self.scope.changes_results() && !self.sizes_the_process()) || self.refuses_kept_content()
    }

    #[must_use]
    pub const fn reaches_the_scan_core(&self) -> bool {
        (self.scope.reaches_the_scan_core() && !self.admits_scans()) || self.refuses_kept_content()
    }

    const fn sizes_the_process(&self) -> bool {
        matches!(self.id, SettingId::MemoryBudget | SettingId::MatchingState)
    }

    const fn admits_scans(&self) -> bool {
        matches!(self.id, SettingId::MemoryBudget)
    }

    const fn refuses_kept_content(&self) -> bool {
        matches!(self.id, SettingId::SpillSpace)
    }

    #[must_use]
    pub fn environment_variable(&self) -> String {
        environment_variable_in(self.scope, self.setting)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingNoLongerTaken {
    scope: Scope,
    setting: &'static str,
    pub instead: &'static str,
}

impl SettingNoLongerTaken {
    #[must_use]
    pub fn name(&self) -> String {
        name_in(self.scope, self.setting)
    }

    #[must_use]
    pub fn environment_variable(&self) -> String {
        environment_variable_in(self.scope, self.setting)
    }
}

pub const SETTINGS_NO_LONGER_TAKEN: [SettingNoLongerTaken; 17] = [
    SettingNoLongerTaken {
        scope: Scope::Spill,
        setting: "mode",
        instead: "leave it out, since content memory.produced-bytes cannot hold is always kept in the spill",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "regular-expression-instructions-per-step",
        instead: "use limits.regular-expression-steps, which bounds the instructions too",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "vba-module-size",
        instead: "leave it out, since the size is fixed at 1GiB",
    },
    SettingNoLongerTaken {
        scope: Scope::Update,
        setting: "disk-space",
        instead: "use update.download-size, which bounds what is taken from each source",
    },
    SettingNoLongerTaken {
        scope: Scope::Update,
        setting: "program-proof-values",
        instead: "use update.program-proof-database-steps, of which it is now a fixed share",
    },
    SettingNoLongerTaken {
        scope: Scope::Update,
        setting: "program-proof-steps",
        instead: "use update.program-proof-database-steps, of which it is now a fixed share",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "files",
        instead: "use limits.objects, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "scan-time",
        instead: "use limits.scan-work, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "certificate-trust-time",
        instead: "use limits.certificate-trust-work, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "module-outputs",
        instead: "use limits.excess-container-records, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "solid-blocks-kept",
        instead: "use limits.decoded-solid-archive-size, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "extra-size",
        instead: "use memory.extra-content, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "extra-files",
        instead: "use limits.extra-content-objects, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "added-scan-time",
        instead: "use limits.extra-content-work, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Limits,
        setting: "program-time",
        instead: "use limits.all-programs-work, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Memory,
        setting: "regenerated-reading",
        instead: "use memory.container-reading, its name now",
    },
    SettingNoLongerTaken {
        scope: Scope::Memory,
        setting: "signature-trust",
        instead: "use memory.certificate-trust, its name now",
    },
];

fn name_in(scope: Scope, setting: &str) -> String {
    format!("{}.{setting}", scope.name())
}

fn environment_variable_in(scope: Scope, setting: &str) -> String {
    format!(
        "{ENVIRONMENT_PREFIX}{}{SCOPE_SEPARATOR}{}",
        environment_word(scope.name()),
        environment_word(setting)
    )
}

pub const ENVIRONMENT_PREFIX: &str = "DEBAR_";
pub const SCOPE_SEPARATOR: &str = "__";

fn environment_word(word: &str) -> String {
    word.to_ascii_uppercase().replace('-', "_")
}

pub const DEFAULT_WALK_DEPTH: u64 = 64;

pub const DEFAULT_WALK_ENTRIES: u64 = 10_000_000;

const REGULAR_EXPRESSION_WORK_SIZING: &str = "it bounds the backtracking steps and instruction dispatches of one search from one start position; one instruction's cost can grow with the subject's length, as a repeated byte run or a backreference does, so `limits.scan-work`, which every search counts against, bounds the total";

const REGULAR_EXPRESSION_STACK_SIZING: &str = "each entry a search holds takes at most 32 bytes; `limits.regular-expression-stack` bounds them all, so one search holds at most that many times 32 bytes";

const PROGRAM_WORK_SIZING: &str = "processor: the default allows one run some seconds of processor on a current server core, and nine eighths of `limits.all-programs-work` bound all of a scan's runs together: two runs at the default fit in its own; the heaviest programs found in published packages, of 18 to 20 MiB, take 692 to 798 million units; memory and disk: none";

const PROGRAM_STATE_SIZING: &str = "memory: a scan's peak heap grows by at most this amount while a run holds it, and by nothing once the run ends; processor: setting up a run's state is charged as program work before it is made, one unit for every 293 bytes zeroed and every 235 bytes of starting globals copied, so `limits.program-work` and `limits.all-programs-work` bound it; disk: none";

const PROGRAM_BUFFERS_SIZING: &str = "memory: buffer pages are held within `memory.produced-bytes`, beside a working set of 16 pages (64 KiB) while a run uses buffers it cannot hold, and a page table of about 32 bytes for each page allocated, at most 1 MiB at the default; disk: the pages that do not fit are sealed into the scan's spill, so this amount, in whole 128 KiB chunks, is a term of the kept bound and of `spill.space` `auto`; processor: making a buffer is charged as program work, one unit for every 293 bytes zeroed, and every page opened from the spill is charged to `limits.all-programs-work` at its measured cost";

const ALL_PROGRAMS_WORK_SIZING: &str = "processor: the work allowed is the same on every machine, and a faster machine finishes it sooner; a scan's programs do at most nine eighths of this, its reserve included, 180 s at the default, and its processor work is at most the sum of that, `limits.scan-work` and `limits.certificate-trust-work`, 490 s at the defaults, and of `limits.extra-content-work` as well when the scan has extra content, and of a sixteenth of `limits.scan-work` and one of that as well when it reads an Office document's macros; the default holds two runs that each reach the default `limits.program-work`, and the heaviest published package found, of 40 programs, takes 68% of it, where most files take none; memory and disk: none";

const LARGE_PAGE_SIZING: &str = "a page of 100 MiB of table rows takes a few seconds to scan through every view and holds some tens of MiB of memory of its own, and pages built to be slow stop at `limits.scan-work`; the views are held in memory up to `memory.produced-bytes` and in the scan's spill beyond it, and a script while it is normalised within `memory.picture-or-script`";
const SCAN_PEAK_SIZING: &str = "memory: the scans running at once hold at most this amount together, beside what the process holds once ready; one scan's peak is the sum of a fixed state of 8MiB, 1MiB for the accounts of which bytes of each object were scanned, the larger of `memory.picture-or-script` and what matching one object holds, since no picture is decoded and no script normalised while an object is matched, `memory.produced-bytes`, the 384.5KiB the byte store works in, `memory.read-ahead` with 256 bytes for each of its 4KiB pages, 16 bytes for each 128KiB chunk one scan can keep, 32 bytes for each 4KiB page of `limits.program-buffers` and 64KiB beside them, about 19 MiB for a PDF stream's chain of 64 filters while it decodes, for the object and each level it nests to up to `limits.depth`, 32KiB with one find and one rescan of each kind of object and 104 bytes for each of `limits.objects` and `limits.extra-content-objects`, 24 bytes for each of `memory.type-finds`, about 600 bytes at the default `limits.depth` for each of `limits.extra-content-objects` while it waits to be scanned, `memory.decoder`, `memory.container-reading`, `memory.certificate-trust`, `memory.program-state`, `memory.extra-content`, `memory.results`, and 416 bytes for each of `limits.objects` and `limits.extra-content-objects`, for an object of the scanned file a hash trusts. What matching one object holds is the sum of `memory.matching-state`, `memory.whole-object-bytes` or 128KiB if larger, 320 bytes for each of `memory.waiting-candidates`, the second pass's index for `memory.second-pass-programs`, 352 bytes for each of the 65,536 hits one matching pass holds and of `memory.second-pass-programs`, 96 bytes for each of `memory.type-finds`, `limits.objects` and `limits.extra-content-objects`, and 32 bytes for each of `limits.regular-expression-stack`. Processor and disk: none";

const SCAN_SPEED_SIZING: &str = "processor time grows in proportion to the bytes scanned; `debar measure-scan` measures it on this machine";

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn settings_table() -> [Setting; 90] {
    [
        Setting {
            id: SettingId::FileSize,
            scope: Scope::Limits,
            setting: "file-size",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_FILE),
            },
            does: "The largest file scanned, and the largest object extracted from one; a larger one is not scanned.",
            bound: Bound::Ceiling {
                bounds: "the bytes of one file or one extracted object",
                sizing: "disk: the spill of one scan can take this much for a view at every other level of `limits.depth`, nine times at the default; processor: time grows with the bytes scanned",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::EmbeddedExecutableSize,
            scope: Scope::Limits,
            setting: "embedded-executable-size",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_EMBEDDED_EXECUTABLE),
            },
            does: "The most bytes from a Windows executable found inside another file to that file's end. An executable found there with more bytes after its start is not scanned as an object of its own, and `embedded-executable-size` is named among the limits reached, so a file with nothing detected is not wholly scanned; its bytes are still scanned as part of the file holding it.",
            bound: Bound::Ceiling {
                bounds: "the bytes of one executable found inside another file, which run to that file's end",
                sizing: SCAN_SPEED_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ScanSize,
            scope: Scope::Limits,
            setting: "scan-size",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_SCAN),
            },
            does: "The most bytes one scan covers, the file and every object extracted from it together; an object that does not fit what is left is skipped. Extra content (see `memory.extra-content`) counts against as much again of its own, never against this.",
            bound: Bound::Ceiling {
                bounds: "the bytes one scan covers",
                sizing: "disk: the spill of one scan can take twice this much; processor: time grows with the bytes scanned",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::Objects,
            scope: Scope::Limits,
            setting: "objects",
            kind: Kind::Count {
                unit: "objects",
                default: Amount::Bounded(DEFAULT_MOST_FILES),
            },
            does: "The most objects one scan covers, the file itself among them; objects past it are not scanned.",
            bound: Bound::Ceiling {
                bounds: "the objects one scan covers",
                sizing: "processor: time grows with the objects scanned; memory: 104 bytes for each object at each level of `limits.depth`, and 96 while an object is matched",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::Depth,
            scope: Scope::Limits,
            setting: "depth",
            kind: Kind::Depth {
                default: Level::of(DEFAULT_DEEPEST_LEVEL),
            },
            does: "The deepest level an extracted object is scanned at, the file itself at level 0; objects nested deeper are not scanned.",
            bound: Bound::Ceiling {
                bounds: "how deeply extracted objects nest",
                sizing: "memory: each level can hold about 19MB at the defaults, for what is found while the objects in it are scanned, and one more object's state on the scanning thread's stack",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::DecodedSolidArchiveSize,
            scope: Scope::Limits,
            setting: "decoded-solid-archive-size",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_SOLID_BLOCKS),
            },
            does: "Together, across all archives, the most decoded bytes of solid blocks one scan keeps at once, at every depth. A solid block is a folder of an archive whose files are compressed together, such as a 7z folder or an LZX or Quantum CAB folder: a 7z folder and such a CAB folder are decoded once, as far as each of their files needs when the walk reaches it; its bytes up to the end of the last of its files that can be scanned, by their size against `limits.file-size` and what remains of `limits.scan-size`, are kept in the content the scan keeps, held within `memory.produced-bytes` and spilled beyond it, and its files are read from them. A 7z folder whose kept bytes would take the solid blocks kept past this is not decoded and its files are not scanned; an LZX or Quantum CAB folder is kept only as far as fits, and its files kept whole are scanned; the parts of a Windows help file's compressed section that decode alone are each decoded once, as far as its files need, and kept the same way; in each case `decoded-solid-archive-size` is named among the limits reached for a file left unscanned and the scan is not wholly scanned. The default, 2GiB, holds the largest folder a supported format allows, whatever `limits.scan-size` is.",
            bound: Bound::Ceiling {
                bounds: "the decoded solid blocks one scan keeps at once",
                sizing: "the content one scan keeps, in memory up to `memory.produced-bytes` and in its spill beyond it, grows by up to this amount; a lower value costs no processor time, and leaves the files of a larger folder, or of a CAB folder past what fits, unscanned",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ScanWork,
            scope: Scope::Limits,
            setting: "scan-work",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_LONGEST_SCAN.milliseconds()),
            },
            does: "The work one scan may do, converted from this time by a fixed rate and never read from a clock: reading, decoding, digesting and matching scanned content each count as they are done. The runs of signature programs count against `limits.all-programs-work` instead, and the content they hand back counts here as any other. A scan that spends it stops where it is, keeps what it found and names `scan-work` among the limits reached; two pieces of work that decide something already started finish first: hashing a Windows program's sections, once started within the limit, runs to its end within `limits.section-hash-bytes-per-object-byte`, and the trust check of a detection already found completes; with nothing found, its verdict says the file was not wholly scanned, never that nothing was found. Extra content (see `memory.extra-content`) never counts against it but against `limits.extra-content-work`, so a scan with extra content can do the work of `limits.scan-work` and `limits.extra-content-work` together.",
            bound: Bound::Ceiling {
                bounds: "the processor work of one scan",
                sizing: "the work allowed is the same on every machine; a faster machine finishes it sooner; the setting counts work, not the clock: 300 s of it are about 30 s on a fast processor and 45 to 75 s on a 2.1 GHz cloud server, and the default is that high because an ordinary 60 MB Windows installer of 5,118 files compressed with MSZIP needs about 150 s of it, most of it matching; at the default a scan of one 7z archive of Windows programs was cut from about 200 MiB of unpacked programs compressed by PPMd, 260 MiB by BCJ2 and 250 MiB as 7-Zip packs them by itself, by projection from scans on either side with the official databases",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::CertificateTrustWork,
            scope: Scope::Limits,
            setting: "certificate-trust-work",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_LONGEST_CERTIFICATE_TRUST.milliseconds()),
            },
            does: "The work one scan may do deciding whether Windows executables are trusted by their Authenticode signatures, converted from this time by the same fixed rate as `limits.scan-work` and counted apart from it: reading and checking signatures and certificates, and scanning a signed executable's certificate table before its signature may trust it. Once it is spent, no further executable in the scan is trusted by its signature, each is scanned as any other, and no limit is named, since nothing is left unscanned. This work never draws on `limits.scan-work`, so turning `matching.certificate-trust` on or off leaves the scan's own work allowance unchanged.",
            bound: Bound::Ceiling {
                bounds: "the processor work one scan spends deciding signature trust, beside the work `limits.scan-work` allows",
                sizing: "the work allowed is the same on every machine; a faster machine finishes it sooner; a scan's processor work is at most the sum of this, `limits.scan-work` and nine eighths of `limits.all-programs-work`, and of `limits.extra-content-work` as well when the scan has extra content, and of a sixteenth of `limits.scan-work` and one of those nine eighths as well when it reads an Office document's macros, since this setting's work, in required and extra content alike, is counted on one meter of its own; a legitimate signature takes a small fraction of the default",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::DecodedScriptSize,
            scope: Scope::Limits,
            setting: "decoded-script-size",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MOST_DECODED_SCRIPT_BYTES),
            },
            does: "The most bytes decoding may add to one script of a web page. Decoded text past it is left out of the page's scripts, `decoded-script-size` is named among the limits reached, and with nothing detected the page is `incomplete`.",
            bound: Bound::Ceiling {
                bounds: "the bytes decoding adds to one script",
                sizing: "a decoded script is held in memory up to `memory.produced-bytes`, and regenerated beyond it",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RegularExpressionObjectSize,
            scope: Scope::Limits,
            setting: "regular-expression-object-size",
            kind: Kind::Follows {
                followed: SettingId::FileSize,
                taken: Taken::SizeOrUnbounded,
            },
            does: "The largest object regular-expression signatures are matched in. In a larger object that such a signature could match they are not matched, `regular-expression-object-size` is named among the limits reached, and with nothing detected the file is `incomplete`. `auto`, the default, is `limits.file-size`, so every object scanned is matched; a smaller size saves processor time.",
            bound: Bound::Ceiling {
                bounds: "the bytes regular expressions are matched over",
                sizing: SCAN_SPEED_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::NormalisedPageSize,
            scope: Scope::Limits,
            setting: "normalised-page-size",
            kind: Kind::Size {
                default: Amount::Unbounded,
            },
            does: "The largest web page normalised. At `unbounded`, its default, that is every page `limits.file-size` admits, whatever that setting is. Given a size, a larger page is not matched through its page without comments, its page without tags or its scripts, the limit is named and the scan is not wholly scanned. It does not bound content only Debar finds, which `limits.extra-content-work` and `memory.extra-content` bound.",
            bound: Bound::Ceiling {
                bounds: "the bytes of a web page that are normalised",
                sizing: LARGE_PAGE_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::PageWithoutTagsSize,
            scope: Scope::Limits,
            setting: "page-without-tags-size",
            kind: Kind::Size {
                default: Amount::Unbounded,
            },
            does: "The largest web page matched through its page without tags. At `unbounded`, its default, that is every page `limits.normalised-page-size` lets be normalised, past which no view of a page is made. Given a size, a larger page is matched without it, the limit is named and the scan is not wholly scanned. It does not bound content only Debar finds, which `limits.extra-content-work` and `memory.extra-content` bound.",
            bound: Bound::Ceiling {
                bounds: "the bytes of a web page matched without its tags",
                sizing: LARGE_PAGE_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::NormalisedTextSize,
            scope: Scope::Limits,
            setting: "normalised-text-size",
            kind: Kind::Size {
                default: Amount::Unbounded,
            },
            does: "The largest plain text or script matched through its normalised text. At `unbounded`, its default, that is every text `limits.file-size` admits, whatever that setting is. Given a size, larger text, such as a large log file, is matched without it, the limit is named and the scan is not wholly scanned. It does not bound content only Debar finds, which `limits.extra-content-work` and `memory.extra-content` bound.",
            bound: Bound::Ceiling {
                bounds: "the bytes of text that are normalised",
                sizing: "a log of 100 MiB takes a second or two to scan and some tens of MiB of memory of its own; the normalised text is held in memory up to `memory.produced-bytes` and in the scan's spill beyond it, and `limits.scan-work` bounds the work",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ExcessContainerRecords,
            scope: Scope::Limits,
            setting: "excess-container-records",
            kind: Kind::BoundedCount {
                unit: "records",
                default: DEFAULT_MOST_UNCOUNTED_MODULE_OUTPUTS,
            },
            does: "The most records read from the containers of one scan beyond one for each byte of those containers. A record is an archive's listing of one file, a view of a page or text, or a note such as one of damage; the files taken out are counted by `limits.objects` instead. Past it the scan ends incomplete.",
            bound: Bound::Ceiling {
                bounds: "the records read from one scan's containers",
                sizing: "a record is held only while it is tested, so this bounds no memory; an archive listing more than 100,000 empty files in very few bytes reaches the default",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ReadsPerScannedByte,
            scope: Scope::Limits,
            setting: "reads-per-scanned-byte",
            kind: Kind::BoundedCount {
                unit: "reads",
                default: DEFAULT_READS_OF_EACH_COUNTED_BYTE,
            },
            does: "How many times, on average, a scan may read each byte `limits.scan-size` allows; a scan that reads more ends incomplete. With `limits.scan-size` unbounded there is no such allowance.",
            bound: Bound::Ceiling {
                bounds: "the bytes one scan reads from the file",
                sizing: "a scan reads at most this many times `limits.scan-size` from the file",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::SectionHashBytesPerObjectByte,
            scope: Scope::Limits,
            setting: "section-hash-bytes-per-object-byte",
            kind: Kind::BoundedCount {
                unit: "bytes per object byte",
                default: DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE,
            },
            does: "How many times its own size a Windows program's sections may be hashed, for section-hash signatures, whatever `limits.scan-work` is; past it the remaining sections are not hashed, `section-hash-bytes-per-object-byte` is named among the limits reached and the scan is not complete. A real program hashes about its own size once. Hashing starts only while the scan work limit allows; once started it runs on within this bound even past that limit, and then names `scan-work`. It takes no `unbounded`. A section over 1 GiB is not hashed, and `largest-hashed-section` is named.",
            bound: Bound::Ceiling {
                bounds: "the bytes hashed for one object's sections",
                sizing: "processor time grows with the bytes hashed; sections are read in one forward pass, so hashing costs one more read of the program, from the file or from the bytes its decoding kept, plus the digests, all counted by `limits.scan-work`; reading the scanned file itself is outside `limits.reads-per-scanned-byte`",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::IconGroupEntries,
            scope: Scope::Limits,
            setting: "icon-group-entries",
            kind: Kind::BoundedCountFromOne {
                unit: "entries",
                default: DEFAULT_MOST_ICON_GROUP_ENTRIES,
            },
            does: "How many entries of a Windows program's first icon group are measured for icon signatures; the icons of later entries are not compared, and `icon-group-entries` is named among the limits reached when an entry is left unmeasured, with no limit alert.",
            bound: Bound::Ceiling {
                bounds: "the icons measured for one Windows program",
                sizing: "each entry decodes the icons it names, each at most 256 by 256 pixels, scaled to at most 32 by 32 before it is measured, all counted by `limits.scan-work`; processor: the cost is linear in the entries measured, a few milliseconds an entry on a current core; memory: one decoded icon, at most 256 KiB, is held at a time, and each measured icon keeps a few hundred bytes; disk: none",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ExecutableImports,
            scope: Scope::Limits,
            setting: "executable-imports",
            kind: Kind::BoundedCountFromOne {
                unit: "functions",
                default: DEFAULT_MOST_EXECUTABLE_IMPORTS,
            },
            does: "How many functions a Windows program's import table may name and still be hashed, for import table hash signatures; the table of a program that names more is not compared, and `executable-imports` is named among the limits reached and the scan is not complete, with no limit alert. No table is read unless such a signature is loaded.",
            bound: Bound::Ceiling {
                bounds: "the functions read from one Windows program's import table",
                sizing: "processor: a program with ordinary names at the default was hashed in 0.06 s, and one naming a 256-byte function of a 256-byte library as many times in 0.6 s, with MD5, SHA-1 and SHA-256 signatures loaded, all of it counted in `limits.scan-work`; memory: 16KiB whatever the value; the longest table of 59 real programs measured names under 1,000 functions",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RtfObjectDataDepth,
            scope: Scope::Limits,
            setting: "rtf-object-data-depth",
            kind: Kind::BoundedCountFromOne {
                unit: "groups",
                default: DEFAULT_DEEPEST_RTF_OBJECT_DATA,
            },
            does: "How many groups of an RTF document may be open inside object data at once, each pausing the embedded object it interrupts; a group opened past it ends the reading of the document, the objects already ended and those still open are scanned, and `rtf-object-data-depth` is named among the limits reached with no limit alert.",
            bound: Bound::Ceiling {
                bounds: "the paused embedded objects of one RTF document",
                sizing: RTF_OBJECT_DATA_DEPTH_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RegularExpressionSteps,
            scope: Scope::Limits,
            setting: "regular-expression-steps",
            kind: Kind::CountFromOne {
                unit: "steps",
                default: Amount::Bounded(DEFAULT_STEPS_PER_START),
            },
            does: "The most steps a regular expression matched by backtracking takes from one start position, each a choice it opens or returns to; past it the search gives up and the expression finds no further match in that object, keeping the matches it found before; `regular-expression-steps` is named among the limits reached and the scan is not complete.",
            bound: Bound::Ceiling {
                bounds: "the processor work of one backtracking search",
                sizing: REGULAR_EXPRESSION_WORK_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RegularExpressionChoices,
            scope: Scope::Limits,
            setting: "regular-expression-choices",
            kind: Kind::CountFromOne {
                unit: "choices",
                default: Amount::Bounded(DEFAULT_LIVE_CHOICES),
            },
            does: "The most choices a regular expression matched by backtracking holds open at once; past it the search gives up and the expression finds no further match in that object, keeping the matches it found before; `regular-expression-choices` is named among the limits reached and the scan is not complete. `limits.regular-expression-stack` still bounds a search's memory at `unbounded`.",
            bound: Bound::Ceiling {
                bounds: "the depth of one backtracking search",
                sizing: REGULAR_EXPRESSION_STACK_SIZING,
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RegularExpressionStack,
            scope: Scope::Limits,
            setting: "regular-expression-stack",
            kind: Kind::BoundedCountFromOne {
                unit: "entries",
                default: DEFAULT_STACK_ENTRIES,
            },
            does: "The most entries a regular expression matched by backtracking holds to return to, its open choices and the captures to restore together; past it the search gives up and the expression finds no further match in that object, keeping the matches it found before; `regular-expression-stack` is named among the limits reached and the scan is not complete.",
            bound: Bound::Ceiling {
                bounds: "the memory of one backtracking search",
                sizing: REGULAR_EXPRESSION_STACK_SIZING,
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WholeObjectBytes,
            scope: Scope::Memory,
            setting: "whole-object-bytes",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_WHOLE_OBJECT_BYTES),
            },
            does: "The most bytes of one object held in memory while regular expressions and byte comparisons are matched over it whole; a larger object whose bytes are not already in memory is not held whole and is read again as matching needs it, and one already in memory is matched where it is. The same amount bounds the bytes held back for a signature candidate waiting for bytes far ahead, such as a subsignature placed anywhere in a section: past it, the candidate's bytes are released and read again when it is verified. Detections are the same at any value in scans that reach no limit; reading part of an object again within one search, and producing its bytes again, such as decoding them, count against `limits.scan-work`, so a smaller value can reach the scan work limit sooner, and `scan-work` is then named among the limits reached.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for matching an object whole",
                sizing: "peak memory per scan grows by up to this amount, or one 128 KiB page; a lower value reads a larger object again for each regular expression, which costs processor time. At `unbounded`, an object is held whole, as large as `limits.file-size` lets it be",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::SecondPassPrograms,
            scope: Scope::Memory,
            setting: "second-pass-programs",
            kind: Kind::Count {
                unit: "programs",
                default: Amount::Bounded(DEFAULT_SECOND_PASS_PROGRAMS),
            },
            does: "The most programs the second pass over an object searches through an index of its own, built for the signatures the first pass armed; with more armed, it searches every signature of the second pass instead, which costs time, not detections.",
            bound: Bound::Ceiling {
                bounds: "the memory of the second pass's index",
                sizing: "the index grows in proportion to the programs it holds; a lower value costs processor time on objects whose first pass arms many signatures",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WaitingCandidates,
            scope: Scope::Memory,
            setting: "waiting-candidates",
            kind: Kind::Count {
                unit: "candidates",
                default: Amount::Bounded(DEFAULT_WAITING_CANDIDATES),
            },
            does: "The most signature candidates one object's pattern matching keeps waiting for bytes far ahead, such as a subsignature placed by a range running to the end of a section or of the object, together with the later candidates of the same signature held behind them. The count is taken position by position through the object, a candidate waiting from its anchor until the bytes it needs, so the same candidates are given up however the object's bytes arrive. A waiting candidate holds none of the object's bytes: when it is verified, the bytes it needs are read again. Past this count every waiting and held candidate is given up, so a signature that needed one can go undetected; `waiting-candidates` is named among the limits reached and the scan is not complete. Candidates that wait no further than 4 KiB past their anchor, and those that find a type, never count against it.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for candidates waiting far ahead",
                sizing: "each waiting or held candidate takes up to about 320 bytes, so peak memory per scan grows by up to about 10 MiB at the default; a lower value gives up waiting signatures sooner, and costs no processor time or disk. Reading a waiting candidate's bytes again costs processor time in proportion to the bytes it needs. At `unbounded`, as many candidates wait as a file's signatures produce",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::HeldTypeFinds,
            scope: Scope::Memory,
            setting: "type-finds",
            kind: Kind::Count {
                unit: "finds",
                default: Amount::Bounded(DEFAULT_HELD_TYPE_FINDS),
            },
            does: "The most finds of types acted on at an offset, such as a self-extracting archive's mark, that one object's pattern matching holds at once beyond those recorded within the count of found objects acted on, and that the objects open at once, each found in the one before, keep together while what they hold is scanned. Finds further back than the longest of the image's type signatures are settled first, keeping only what the scan can act on. Finds recorded within that count never count against it while `limits.objects` is bounded; with `limits.objects` unbounded they count against it too. When it is full, settling is tried once more and only while it frees at least half of it; past that, further finds are not held, or not kept, so a mark beyond the count of found objects acted on can go unnamed; `type-finds` is named among the limits reached and the scan is not complete. Detections already found are kept, and a file listed as a false positive is still trusted.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for types found at offsets",
                sizing: "each find takes up to about 96 bytes while its object is matched, which peak memory counts only where matching one object holds more than `memory.picture-or-script`, and 24 bytes while what its object holds is scanned, once for the whole scan and not for each level, so peak memory per scan grows by 3 MiB at the default; a lower value names the limit sooner on files holding many marks, and costs no processor time or disk. At `unbounded`, the finds held are bounded only by the settling of finds already behind the longest type signature",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ResultsMemory,
            scope: Scope::Memory,
            setting: "results",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MOST_HELD_FOR_RESULTS),
            },
            does: "The most memory one scan holds for what it reports and for what its signatures still ask for: the detections listed, each name held once however often it is found, the limits reached and the content not scanned, up to the written result, and, while an object's nested content is scanned, the rescans and programs its logical signatures asked for. What finds no room is not listed, and `results` is named among the limits reached; a detection counts for the verdict with or without the room, and the first of each limit is always named. Detections of a name already listed, and further objects reaching a limit already named, take at most half of it, and so do the detections of one object while it is matched, so the first detection of another name finds room after them. An object whose signatures ask for more rescans than fit is rescanned once as each kind asked for; a program or an icon comparison asked for that finds no room is not run, and the result names `what-signatures-asked-for` as not scanned: at very small values a file only that program or comparison would detect is `incomplete`, never `clean`.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for its detections and findings",
                sizing: "memory: peak memory per scan grows by this amount. A detection takes 120 bytes, and the first of its name about 410 bytes more for a name of 40 characters, held to the end of the scan and written in the result, so the default of 16 MiB lists about 31,000 detections of different names, or 69,000 of names already listed; a limit reached in a further object takes about 600 bytes. A finished result is no longer counted in `memory.budget` while it waits to be written, and where whoever reads the output is slower than the scans, two for each scan that can run at once can wait beside the one being written, each within this amount. With `matching.every-match` off, a scan lists one detection, or the latest potentially unwanted one at each level of nesting. Processor and disk: none. At `unbounded`, what is listed grows with the objects of the scanned file times the signatures each matches",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ProducedBytes,
            scope: Scope::Memory,
            setting: "produced-bytes",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MOST_PRODUCED_BYTES_HELD),
            },
            does: "The most bytes format modules produce (decoded, decompressed or normalised content) that one scan holds in memory at once; beyond it, the decompressed content of bzip2, gzip and xz files, 7z, CAB and ZIP members, mail parts, a PDF's decoded streams, object streams, scripts and page text, a web page's views, normalised text, OLE2 streams' inflated content and VBA project text is produced once and sealed into the scan's spill in `spill.directory`, which costs no detections, but each page opened from the spill counts 136 units against `limits.scan-work`, so a scan that spills can reach that limit sooner (a VBA project's module streams are decompressed twice, to check them and to write the text, at any value). A lower value can therefore make the scan work limit arrive sooner, before a later match, and the scan says so, never silently: it ends with a limit reached, naming `scan-work`. A web page's later views that do not fit are each normalised again from the page, once, read outside that allowance and charged to `limits.scan-work` like the page's first normalising. One known exception leaves content out and names `produced-bytes` among the limits reached: a VBA project whose `dir` stream does not fit.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for produced content",
                sizing: "peak memory per scan grows by up to this amount, plus up to 384.5KiB the scan's byte store works in once a module first produces into it (its top two 128KiB chunks and one sealed chunk), and, once it reads back from its spill, the pages `memory.read-ahead` keeps open with up to 256 bytes of bookkeeping for each 4KiB page: beside this setting, at any value of it, the store works in at most 4.63MiB at the default `memory.read-ahead` and 1,088.4MiB at 1GiB, the largest it takes. At `unbounded`, produced content is held in memory, as large as `limits.file-size` and `limits.scan-size` let it be, and without bound when both are `unbounded`",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ReadAhead,
            scope: Scope::Memory,
            setting: "read-ahead",
            kind: Kind::SizeBetween {
                least: ReadAhead::LEAST,
                largest: ReadAhead::LARGEST,
            },
            does: "The most bytes of pages opened from the scan's spill that one scan keeps open, the least recently read given up first, so a page read again while it is kept is not opened again. It takes no less than 4MiB, the 1,024 pages of 4KiB that a read out of order is charged by against `limits.scan-work`, so a page kept open is never charged its opening twice while the charge counts it as touched, and at most 1GiB. It never changes what a scan sees; a larger value opens fewer pages again, and each page opened counts against `limits.scan-work` as `memory.produced-bytes` says.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for pages opened from its spill",
                sizing: "peak memory per scan grows by up to this amount, and by up to 256 bytes of bookkeeping for each 4KiB page, once the scan reads back from its spill, and by nothing for a scan that spills nothing, beside `memory.produced-bytes` and the 384.5KiB the byte store works in: the store works in at most 4.63MiB at the default and 1,088.4MiB at 1GiB, beside `memory.produced-bytes`; a smaller value opens a page read again from the spill once more, 136 units of `limits.scan-work` each",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::CertificateTrustMemory,
            scope: Scope::Memory,
            setting: "certificate-trust",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MOST_SIGNATURE_TRUST_MEMORY),
            },
            does: "The most memory one scan holds at once to judge whether a Windows executable's signature trusts it: a record for each distinct certificate the signature embeds, the bookkeeping of the chain search, and the copies of a certificate, its signature and the signed attributes made while one is verified. What a judgement leaves free remembers which signatures the scan has already verified, so that one shared by many executables is verified once; these give way to a judgement that needs their room, and forgetting them never names the limit. A signature whose judgement does not fit does not trust the executable, which is scanned as any other, and the limit is named",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds to judge a Windows executable's signature",
                sizing: "memory only, held while one signature is judged and given back after, a little over 1 KiB for each distinct certificate it embeds; the signatures remembered as verified, 99 bytes each, are held until the scan ends; the largest certificate tables of signed Windows executables in use need a few KiB to be judged, so the default of 256 KiB leaves ample room",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ContainerReading,
            scope: Scope::Memory,
            setting: "container-reading",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MOST_REGENERATED_READING_MEMORY),
            },
            does: "The most memory one scan holds at once to read content that is decoded again each time it is read instead of being kept, such as an OLE2 stream, across every such object open at once, nested ones included: each holds the most its reading can keep from when it is made until it is let go, or until its scan ends when it is handed to the scan, a bit for each sector of an OLE2 document. It also holds what a container keeps to find such content in itself: an OLE2 document's sector tables and chains, a bit for each directory entry its walk can reach, the entries and folders its walk keeps, each stream it keeps for its own findings or its VBA project, and a bit for each sector of a stream while its length is measured, a ZIP archive's list of members, and of those its directory names that were not read, until they are extracted, a mail message's plan of its parts until they are scanned, a header of one of its parts past 256 KiB, ten times over, while it is read, and what the headers of each part and of each message in it state past 1 KiB, until that part is planned, and a text of it, twice, with the links it shows while they are checked, up to 16 KiB of places its text is counted at, thinned out where they do not fit and nothing left out, up to 64 KiB of it read ahead, read in smaller pieces where they do not fit, and 128 bytes for each message opened as extra content, which is opened again where they do not fit, from 1 to 16 pages of 16 KiB of a PDF kept to be read again, its table of the objects it finds and list of its object streams for as long as it is scanned, an RTF document's record of each group open inside object data and of each piece an object's bytes are kept in, a web page's list of the files its data URIs hold and the arguments of a script's tag, the readings a PDF object stream decoded again keeps between its objects, a CAB archive's catalogue of its folders and files for as long as they are scanned, what the reader of an XML document or of a XAR archive's table keeps of the text ahead of it, the names of the elements open and of the attributes of the tag it reads, and the list of the contents in that tag's attributes, the nodes read of an HFS+ volume's catalog and attributes, up to 32 KiB each, the list of the files of an ISO 9660 or UDF image, 44 bytes for a file in one piece and 132 for another, and of its packed files that wait to be unpacked, a UDF image's descriptors, partition maps and sparing tables, up to 32 KiB of the directory it reads and a block of its table of free space, where the strings of a Windows program's version information start, 576 bytes for each 4 KiB of the file any of them lies in, while the program is matched, what is remembered of a Windows program's resources while its version information, its icons or its installer's data are looked for, so that each is examined once, 576 bytes for each 4 KiB that holds the start of any, and 4 bytes for each string and string table, and the icons measured, 512 bytes each, until they are compared, and the members an archive inside another file lists and no search of that file opened, until they are scanned. What is read of an ISO 9660 image or an HFS+ volume beyond what the reference reads is held within `memory.extra-content` instead. And it holds what an archive's decoder keeps between the files it hands on, beside the history and the tables `memory.decoder` holds, until the decoder is let go: 64 KiB for each compressed CAB folder and for a Windows help file's section decoded from one place to the next, up to about 1.6 MiB for a 7z folder, most of it the last 1 MiB an LZMA folder decoded, 208 KiB for a RAR 1.5 to 4.x archive and 32 KiB for a RAR 5 one, 112 KiB for a file an HFS+ volume or an Apple disk image holds packed with zlib, 128 KiB for one an HFS+ volume holds packed with LZVN and 1 MiB for one packed with LZFSE, the list of the pieces a decoded folder or a stored CAB file is kept in, and a help file's listing chunk. Seventeen archives one inside another, each with the costliest of these decoders, take about 26 MiB of the default 40 MiB. Sector tables and chains that do not fit are read again from the document each time they are needed instead of being kept, and a PDF object stream's reading that does not fit is decoded again from the stream's start for each read; content whose reading does not fit, the streams of an OLE2 document past where its walk stops fitting, the members of a ZIP archive past those its list fits, the parts of a mail message past those its plan fits, what a header of such a part states past where it stops fitting, the objects of a PDF past those its table and list fit, or all of them when not even one of its pages does, the objects of an RTF document past where its records stop fitting, the data files of a web page past those its list fits, the files of a CAB archive past those its catalogue fits, the contents of an XML document and the members of a XAR archive past where what their reader keeps stops fitting, the files of an ISO 9660 or UDF image past those its list or its structures fit, the members an archive inside another file lists past those there is room for, the links of a mail's text past those that fit, and the folder or file of an archive or a volume whose decoder does not fit, are not scanned, an encoded script's tag is matched with the arguments that fit, and a signature placed at the strings of a Windows program's version information is matched at those that fit; the limit is named and the scan is not wholly scanned",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds to read content decoded again instead of kept, and what its containers and their decoders keep between their parts",
                sizing: "peak memory per scan grows by up to this amount, beside `memory.produced-bytes`",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::Decoder,
            scope: Scope::Memory,
            setting: "decoder",
            kind: Kind::BoundedSize {
                default: DEFAULT_LARGEST_DECODER_HISTORY,
                largest: LARGEST_DECODER_HISTORY_TAKEN,
            },
            does: "The most history the decoders of one scan hold together, at every depth: the MSZIP CAB folders being decoded hold their 32 KiB histories within it, and each 7z folder compressed with PPMd or with BCJ2, and each xz block with more than one filter, holds its history, such as its PPMd model or LZMA2 dictionary, within what the others leave of it, as each LZMA-compressed 7z folder being decoded holds its probability tables, up to 6 MiB, for as long as its files are scanned. A 7z archive holds its header within it while reading and decoding it, and four times what its parsed header is accounted to hold, at most 16 bytes for each header byte, for as long as its files are scanned; an archive whose header does not fit is not scanned, under the `decoder` limit. Any other 7z folder reads its history back from its own decoded content, bounded by `limits.decoded-solid-archive-size`, and an LZX or Quantum CAB folder holds its whole window, at most 2 MiB, outside this while it decodes and within this while the walk is between its files, a window that does not fit then being dropped and the folder decoded again from its start when its next file needs more; a Windows help file whose compressed section must be decoded from one place to the next, as where it translates calls, holds that decoder's window within this for as long as its files are scanned, and one whose section decodes in parts holds the window of the part decoded last within this, where that part goes on, and within 1/128 of this the places where the decoders of other parts stand, whose windows are filled again from the decoded content kept; a part whose place does not fit is decoded again from its start when a file needs more; any other xz block, and the body of an LZMA-compressed Flash file, reads its history back from the content the scan keeps, held within `memory.produced-bytes` and spilled beyond it, so this does not bound it. A decoder keeps only the history the content it has produced needs, never more than its stream declares. An MSZIP CAB folder whose history does not fit what remains is not scanned, and content that refers back further than the history held is decoded only up to that point; either way `decoder` is named among the limits reached and the scan is not wholly scanned. A UPX-packed executable is unpacked into one working image of its room in memory plus 8,192 bytes, which, with its packed data, and with its LZMA decoder's probability tables or, before its LZMA data is decoded over an image already rebuilt, a copy of that image, must fit within what remains of this beside the decoder memory already held, such as the histories of the MSZIP CAB folders and the windows of the RAR archives it lies in; an executable laid out as a UPX-packed one that does not fit is not unpacked, whatever its entry point holds, `decoder` is named and the scan is not wholly scanned. A Upack-packed executable is unpacked into one working image, its three sections' room in memory together, or for its two-section forms the second section's address plus the first and second sections' room, and holds beside it the file's prefix or its second section's raw data, whichever is larger; the two must fit within what remains of this beside the decoder memory already held, such as the histories of the MSZIP CAB folders and the windows of the RAR archives it lies in, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. An FSG-packed executable is decompressed into one working image of its first section's room in memory, and holds its second section's bytes in the file beside it; the two must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. An NsPack-packed executable is decoded into one working image of its declared unpacked length, and holds its LZMA decoder's probability table and its stream's bytes beside it; the three must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A MEW-packed executable is unpacked in one working buffer of its empty section's and the next section's rooms in memory together, into which its section's bytes are read and inside which its LZMA probability table lies; it must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A PESpin-packed executable is unpacked in one working copy of the whole file, beside the 64 KiB at a time it reads to check the file, and each section it decodes, compressed or holding the resources, in a buffer of that section's size in memory beside it; together they must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A Petite-packed executable is unpacked in one working image from its lowest section address to the highest end of a section's raw bytes, into which its sections' bytes are read and inside which its packer's table and streams are decoded; it must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A yC-packed executable is unpacked in one working copy of the whole file, in which its layers and sections are decrypted in place and from which its unpacked image is cut; it must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. An ASPack-packed executable is unpacked in one working image from address 0 to the highest end of a section in memory, into which its sections' bytes are read and its blocks decoded in place, and holds beside it a copy of the block being decoded with 270 bytes more; the two must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A WWPack32-packed executable is unpacked in one working image from address 0 to the highest end in memory of every section but the last, into which the file's first bytes and its other sections' bytes are read and its blocks decoded in place, and holds beside it its last section's raw bytes and a copy of the block being decoded; the three must fit within what remains of this beside the decoder memory already held, and one that does not fit is not unpacked, `decoder` is named and the scan is not wholly scanned. A RAR archive's RAR 5 decoder holds its whole window within it, the archive's declared dictionary held to at least 256 KiB and at most 1 GiB; a file whose window does not fit what remains is not scanned, nor the solid files after it, `decoder` is named and the scan is not wholly scanned, so an archive made with a larger dictionary needs this raised to at least its window. A solid file whose window is larger holds the window held and the larger one together while it grows, so 12 MiB to grow from 4 MiB to 8 MiB, and no setting admits growing from 512 MiB to 1 GiB, which needs 1.5 GiB; a smaller window declared between them does not shrink the one held. A RAR archive's window stays held while the files it holds are scanned, so a RAR archive inside one holds its window within what the outer archive's window leaves: the windows of nested RAR archives, like the histories of the MSZIP CAB folders being decoded, share this one allowance, since they are one machine's memory. Its RAR 1.5 to 4.x decoder holds within it its window, at least 256 KiB and at most 4 MiB (a compressed comment in a RAR 1.5 to 4.x service header, a RAR 2.0 one among them, holds the window its header asks for, up to 8 MiB), its filter memory of a little over 256 KiB, and the PPMd model its PPMd blocks declare, 1 MiB to 256 MiB, which carries from file to file; a file whose window does not fit is not scanned, and one whose PPMd model does not fit is scanned only as far as it decoded, as is each later file that continues that model; either way the solid files after it are not scanned, `decoder` is named and the scan is not wholly scanned. An LHA archive's decoder holds the whole window of the file's method within it while that file is decoded, 2 KiB to 512 KiB; a file whose window does not fit what remains is not scanned, the files after it are, `decoder` is named and the scan is not wholly scanned. A PDF stream filter whose first attempt fails holds the input that attempt read, to read it again from its second line, within what remains of this beside the decoder memory already held; input that does not fit is let go and the filters before it are decoded again from the stream's start, charged to `limits.scan-work`, so nothing is left out and no limit is named. It takes no `unbounded`. The default holds the dictionary of every standard xz preset, the default dictionaries of the RAR 5 writers and the largest PPMd model 7-Zip declares at its levels 1 to 9 or a RAR 2.9 to 4.x archive can declare, 256 MiB.",
            bound: Bound::Ceiling {
                bounds: "the decoder history the MSZIP CAB folders being decoded hold together, the history the 7z folders compressed with PPMd or BCJ2 and the xz blocks with more than one filter hold, the probability tables of the LZMA-compressed 7z folders being decoded, the window a RAR archive's RAR 5 decoder holds, the window, filter memory and PPMd model its RAR 1.5 to 4.x decoder holds, the working image and packed data a UPX-packed executable holds while it is unpacked, with its LZMA probability tables, and the working image and file bytes a Upack-, FSG- or NsPack-packed executable holds while it is unpacked, with NsPack's probability table, the working buffer a MEW-packed executable is unpacked in, and the working copy of the file, the 64 KiB it reads at a time to check the file and the buffer of each section it decodes that a PESpin-packed executable holds, the working image a Petite-packed executable is unpacked in, the working copy of the file a yC-packed executable is decrypted in, the working image and block copy an ASPack-packed executable is unpacked with, and the working image, last section's raw bytes and block copy a WWPack32-packed executable is unpacked with, alone or inside them, the window an LHA archive's decoder holds while it decodes a file, and the input a PDF stream filter whose first attempt failed holds to read it again",
                sizing: "peak memory per scan counts up to 64 MiB of this beside `memory.picture-or-script`, from which what is held past 64 MiB is taken, or the whole of it beside what matching one object holds, whichever sum is larger; it is held for the MSZIP CAB folders, the RAR archives and the UPX-, Upack-, FSG-, NsPack-, MEW-, Petite-, PESpin-, yC-, ASPack- and WWPack32-packed executables being decoded or unpacked together, a packed executable on its own as well as one inside them, and the 7z folders compressed with PPMd or BCJ2 and the xz blocks with more than one filter, nested ones included: one allowance for the whole scan, so nesting never multiplies it, independent of `memory.produced-bytes`; the image an unpacked executable is rebuilt into is held within `memory.produced-bytes`, not this",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ExtraContent,
            scope: Scope::Memory,
            setting: "extra-content",
            kind: Kind::BoundedSize {
                default: DEFAULT_MOST_EXTRA_BYTES_HELD,
                largest: MOST_EXTRA_BYTES_HELD_TAKEN,
            },
            does: "The most bytes of extra content one scan holds in memory while it waits to be scanned. Extra content is what Debar scans beyond what the signature format's reference scanner scans, such as a RAR 5 archive inside another file, and everything found inside it; `docs/beyond-the-reference/` lists it. It is scanned after every other object of the file, so it never takes room, time or a place under a limit from them. An extra object whose bytes are not read straight from the scanned file is held until then, one that is takes only what finds it again, such as an OLE2 stream's place and the sector tables read to follow it, one decoded and kept with other content already takes only the list of the places it is joined from. What modules produce from extra content once it is scanned, such as what a CAB file inside it decompresses to, is kept as the content of the file's other objects was, within `memory.produced-bytes` and in the scan's spill beyond it, and not here. What a mail message is read again with, its boundaries and a record of 16 bytes for each part already scanned, is held here too, and so are the places a normalised form of extra content is made again from, where the form finds no room within `memory.produced-bytes` and the spill. An object that does not fit is not scanned, `extra-content` is named among the limits reached and the scan is not wholly scanned. It takes no `unbounded`.",
            bound: Bound::Ceiling {
                bounds: "the memory one scan holds for extra content that waits",
                sizing: "peak memory per scan grows by up to this amount, beside `memory.produced-bytes`; disk: none, as what waits never spills; processor: none beyond the work `limits.extra-content-work` bounds",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ExtraContentObjects,
            scope: Scope::Limits,
            setting: "extra-content-objects",
            kind: Kind::Follows {
                followed: SettingId::Objects,
                taken: Taken::Count {
                    unit: "objects",
                    default: DEFAULT_MOST_EXTRA_FILES,
                },
            },
            does: "The most objects of extra content (see `memory.extra-content`) one scan covers; objects past it are not scanned, `extra-content-objects` is named among the limits reached and the scan is not wholly scanned. At 0 no extra content is scanned. Extra objects count against this and `limits.depth`, never against `limits.objects`. `auto`, the default, is `limits.objects`, or 10,000 where that is `unbounded`. It takes no `unbounded`.",
            bound: Bound::Ceiling {
                bounds: "the objects of extra content one scan covers",
                sizing: "processor: grows with the objects scanned, within `limits.extra-content-work`; memory: 104 bytes for each object at each level of `limits.depth`, 96 while an object is matched, and about 600 at the default `limits.depth` while it waits to be scanned",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ExtraContentWork,
            scope: Scope::Limits,
            setting: "extra-content-work",
            kind: Kind::Follows {
                followed: SettingId::ScanWork,
                taken: Taken::Duration {
                    default: DEFAULT_LONGEST_ADDED_SCAN.milliseconds(),
                },
            },
            does: "The work one scan may do on extra content (see `memory.extra-content`), measured as `limits.scan-work` measures it and counted apart from it: extra content's reading, decoding, digesting and matching never count against `limits.scan-work`, and required content's never against this, so a scan with extra content can do the work of `limits.scan-work` and `limits.extra-content-work` together. Extra content left when it is spent is not scanned, `extra-content-work` is named among the limits reached and the scan is not wholly scanned. `auto`, the default, is `limits.scan-work`, or 120s where that is `unbounded`. It takes no `unbounded`.",
            bound: Bound::Ceiling {
                bounds: "the processor work one scan does on extra content",
                sizing: "the work allowed is the same on every machine; a scan with extra content can take up to this much longer than `limits.scan-work` alone allows",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::EveryMatch,
            scope: Scope::Matching,
            setting: "every-match",
            kind: Kind::Switch { default: false },
            does: "Reports every detection in a file instead of stopping at the first strong one.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::PotentiallyUnwanted,
            scope: Scope::Matching,
            setting: "potentially-unwanted",
            kind: Kind::Switch { default: false },
            does: "Also reports signatures for potentially unwanted content.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::HeuristicPrecedence,
            scope: Scope::Matching,
            setting: "heuristic-precedence",
            kind: Kind::Switch { default: false },
            does: "Reports a potentially unwanted detection as a strong one, so it ends the scan when found.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::RawOnly,
            scope: Scope::Matching,
            setting: "raw-only",
            kind: Kind::Switch { default: false },
            does: "Types each object and matches its raw bytes once against the signatures for any kind, with no format module, no object found inside it and no other pass.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::CertificateValidityTime,
            scope: Scope::Matching,
            setting: "certificate-validity-time",
            kind: Kind::Moment,
            does: "The moment at which a Windows executable's signer certificate must be valid for its Authenticode signature to trust the file, when the signature carries no legacy countersignature (one that is present but does not verify keeps the signature from trusting the file at any moment, and one that verifies trusts it at any moment). `scan-time`, the default, is the time each scan runs, read once per scan, so a signer's certificate expiring can change a file's verdict from one day to the next. `databases` is the newest build time the loaded signed databases record, an unsigned database's never counting; with none recorded, such a signature never trusts the file. A fixed moment, in RFC 3339 or as seconds since 1970-01-01T00:00:00Z, gives the same verdict for the same file, databases and settings on every run.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::CertificateTrust,
            scope: Scope::Matching,
            setting: "certificate-trust",
            kind: Kind::Switch { default: true },
            does: "Lets a Windows executable whose Authenticode signature verifies through a trusting certificate rule be trusted, reported with no detection and not scanned. Turned off, no file is trusted by a certificate rule and every such executable is scanned as any other, while blocking certificate rules still detect: for an operator who would rather scan every file than rely on a signing key staying out of the wrong hands, or who wants each verdict to depend on the file's content alone.",
            bound: Bound::Grant {
                grants: "trust of a Windows executable by its signature, which one scan may withdraw but never give where the process does not",
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ProgramWork,
            scope: Scope::Limits,
            setting: "program-work",
            kind: Kind::Count {
                unit: "units",
                default: Amount::Bounded(DEFAULT_MOST_PROGRAM_WORK),
            },
            does: "The most program work one run of a signature program may do, counted in units of program work: each instruction is one unit, each argument a call passes one more, each byte read from the object one more, and copying, filling, comparing, reading into memory and searching one unit for each block of bytes they handle, with two more for each read of the object and four for each write of content. A run that reaches it reports nothing, and `program-work` is named among the limits reached, so a file with nothing detected was not wholly scanned. A run is also bounded by what is left of `limits.all-programs-work` and its share of the reserve behind it, which count two units for every unit of program work.",
            bound: Bound::Ceiling {
                bounds: "the processor work of one signature program's run",
                sizing: PROGRAM_WORK_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::AllProgramsWork,
            scope: Scope::Limits,
            setting: "all-programs-work",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_LONGEST_PROGRAM_TIME.milliseconds()),
            },
            does: "The work all the signature programs of one scan may do together, converted from this time by the same fixed rate as `limits.scan-work` and counted apart from it, two units for every unit of program work. Once it is spent, a reserve of one eighth more opens, so that the programs after a costly one still run: there the runs of one program together may take at most an eighth of what the other programs leave, and one run at most half of what its program may still take. So the default allows 180 s of work in all. A run that would do more stops, and a program with no work left to it is skipped; each is named as not scanned with cause `limit`, and `all-programs-work` is named among the limits reached, so a file with nothing detected was not wholly scanned; everything else in the file is still scanned. Programs never draw on `limits.scan-work`, so none of them can keep the rest of a file from being scanned, but by handing back content, which counts there as any other.",
            bound: Bound::Ceiling {
                bounds: "the processor work of all the signature programs one scan runs, beside the work `limits.scan-work` allows",
                sizing: ALL_PROGRAMS_WORK_SIZING,
            },
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ProgramState,
            scope: Scope::Memory,
            setting: "program-state",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_PROGRAM_STATE),
            },
            does: "The most fixed state a run of a signature program holds: its globals, the facts it is given and the frames of the calls it has made. A run that would hold more reports nothing, and `program-state` is named among the limits reached, so a file with nothing detected was not wholly scanned. Runs on one scan never overlap, so this is also the most that all of a scan's runs hold at once.",
            bound: Bound::Ceiling {
                bounds: "the memory of one signature program's run",
                sizing: PROGRAM_STATE_SIZING,
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ProgramBuffers,
            scope: Scope::Limits,
            setting: "program-buffers",
            kind: Kind::BoundedSize {
                default: DEFAULT_MOST_PROGRAM_BUFFER_BYTES,
                largest: MOST_PROGRAM_BUFFER_BYTES_TAKEN,
            },
            does: "The most memory the buffers that signature programs allocate may hold at once in one scan, each buffer counted in whole 4 KiB pages. A buffer larger than `limits.file-size`, or one that would take the scan's buffers past this, is never handed to the program: the run reports nothing, the limit is named among the limits reached, and a file with nothing detected was not wholly scanned. A buffer is freed when the run that made it ends. It takes no `unbounded`. The default holds what the official databases' programs allocate on an object as large as the default `limits.file-size`, one object's length and 5,000 bytes, with room to spare.",
            bound: Bound::Ceiling {
                bounds: "the memory signature programs' buffers hold in one scan",
                sizing: PROGRAM_BUFFERS_SIZING,
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::Programs,
            scope: Scope::Matching,
            setting: "programs",
            kind: Kind::Switch { default: true },
            does: "Runs the signature programs whose triggers match. Off, no program runs, and each program that would have run or been named as not built is named as not scanned with cause `setting`, naming this setting, so a file with nothing detected is not wholly scanned; a file trusted by a false-positive hash stays trusted.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::UnsignedPrograms,
            scope: Scope::Matching,
            setting: "unsigned-programs",
            kind: Kind::Switch { default: false },
            does: "Also runs signature programs from database files outside their publisher's signed containers, such as a program file loaded on its own. Off, such a program does not run and is named as not scanned with cause `setting`, naming this setting, as `matching.programs` off names the programs it skips.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::PictureOrScript,
            scope: Scope::Memory,
            setting: "picture-or-script",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_LARGEST_PICTURE),
            },
            does: "The most memory one scan may hold to decode a picture for its fingerprint or to normalise one script of a web page, whichever needs more: it never does both at once. Decoding a picture holds the band of rows being shrunk, or the whole picture where its rows arrive out of order (an interlaced PNG or GIF, or one under 32 rows) or its decoder gives no rows (a baseline JPEG whose components arrive in separate scans), with what its decoder holds beside it. A baseline JPEG of one scan is decoded a row of its blocks at a time, and so is a progressive one once all its scans are read, with every component's coefficients held, two bytes a sample. What a picture needs is computed from its header before anything is decoded; a picture that needs more is not decoded and has no fingerprint, and `picture` is named among the limits reached, so a file with nothing detected is not wholly scanned. The rest of the scan goes on. Normalising a script holds its tokens, names and strings, and those of what it unpacks, up to about six times their size, or fifteen where they are nearly all declarations; a script that would need more is left out of the page's views, `script` is named, and the rest of the page is matched.",
            bound: Bound::Ceiling {
                bounds: "the memory one picture's decoding, or one web page script's normalising, holds",
                sizing: "peak memory per scan counts the larger of this amount with up to 64 MiB of `memory.decoder`, and of what matching one object holds, about 183 MiB at the defaults, with the whole of `memory.decoder`, since neither is held while the other is, so a value below about 382 MiB lowers nothing at the defaults. What the decoders around a picture or script hold past 64 MiB is taken from this amount: 384 MiB of the default are left inside a 7z archive whose PPMd model takes 256 MiB, and never less than what matching one object holds. A streamed picture holds about 60 bytes per pixel of its width (a 13,000 by 13,000 PNG under 1 MiB), a baseline JPEG of one scan about 100 and three times its file, a picture held whole one byte per pixel, a progressive JPEG two bytes a sample and three times its file, a JPEG of separate scans nine bytes per pixel. The default, 576MiB, holds every PNG, GIF, BMP and baseline JPEG of one scan the signatures fingerprint, a progressive JPEG of up to about 94 megapixels at 4:4:4, 141 at 4:2:2 and any at 4:2:0, a JPEG of separate scans of up to about 66, and a TIFF, unless it is one JPEG strip of more than about 49; 1GiB holds a progressive one of up to about 168 at 4:4:4, and 2GiB every picture whose file is small. An A4 page scanned at 1200 dpi, about 139 megapixels, and saved as a progressive JPEG fits the default at 4:2:0; at 4:4:4 its scan is incomplete, naming `picture`, until this is 1GiB. A script counts as up to about six times its size with what it unpacks, or fifteen where it is nearly all declarations, so the default holds any script of up to about 38 MiB and one of ordinary code of up to about 96 MiB, and 64MiB any of up to about 4 MiB; processor: a picture is charged to `limits.scan-work` before it is decoded, per pixel, per row and per term of its shrinking",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::MatchingState,
            scope: Scope::Memory,
            setting: "matching-state",
            kind: Kind::Size {
                default: Amount::Bounded(DEFAULT_MATCHING_STATE_BYTES),
            },
            does: "The most matching state the image's signatures may need one scan to hold: the record of which signatures and parts of signatures an object's matching has seen and counted, and the candidates one position of one matching pass can bring, which grow with the signatures the image holds. A scan whose record grows past what the image declares it needs fails as a malformed image. An image that needs more is refused: at start, which then does not scan, and when a newer image is published, which is then not used and the image in use is kept. It never changes what a scan sees.",
            bound: Bound::Ceiling {
                bounds: "the matching state one scan holds for the image's signatures",
                sizing: "peak memory per scan grows by up to this amount; the official databases need about 61 MB, so the default of 128 MiB leaves room for them to grow, or for about 78,000 container signatures (`.cdb`) of your own beside them, at 928 bytes each; processor and disk: none",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::MemoryBudget,
            scope: Scope::Memory,
            setting: "budget",
            kind: Kind::MemoryBudget,
            does: "The most memory all the scans one process runs at once may hold together. A scan is admitted, in arrival order, only once its peak memory fits what the scans already running leave of this amount; its peak is computed from its effective settings. Start refuses an amount below one scan's peak, and refuses any amount while a setting the peak counts is `unbounded`, since such a scan's peak is unbounded. At `unbounded`, scans are admitted by `threads.scans` alone. `auto`, the default, is resolved once at start, from the memory this process may use: the least of its control groups' limits and the machine's memory. It takes 7/8 of what remains of that memory after 64MiB for the ready process, and the eighth left over is for what one scan's peak does not count, such as the image pages a scan touches and the memory that ended scans leave, which `debar scan` holds within an eighth of this amount. It is never less than one scan's peak, so scans then run one at a time, and it is `unbounded` while that peak is. Where it is raised to one scan's peak past 7/8 of that memory, `debar settings` and `debar scan` warn, naming the peak and the memory. `debar settings` prints the bytes it resolved to and where they came from. If that memory cannot be read, a scan refuses to start, naming why, and `debar settings` lists `auto` as unresolved, with the reason.",
            bound: Bound::Ceiling {
                bounds: "the peak memory of all the scans one process runs at once",
                sizing: SCAN_PEAK_SIZING,
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::PictureHashes,
            scope: Scope::Matching,
            setting: "picture-hashes",
            kind: Kind::Switch { default: true },
            does: "Decodes pictures (PNG, GIF, JPEG, TIFF and BMP) to compute the fingerprint that image fuzzy hash signatures test. Off, no picture is decoded, and the pictures a loaded signature could test are named as not scanned with cause `setting`, naming this setting, so a file with nothing detected is not wholly scanned.",
            bound: Bound::NotABound,
            per_request: PerRequest::Allowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::OutputFormat,
            scope: Scope::Output,
            setting: "format",
            kind: Kind::OutputFormat {
                default: OutputFormat::Auto,
            },
            does: "How `debar scan` writes each file's result: `json-lines`, one JSON object per line; `text`, one line per file for a person to read; or `auto`, text when standard output is a terminal and JSON Lines otherwise.",
            bound: Bound::Ceiling {
                bounds: "how each result is written to standard output, one line per file in either format",
                sizing: "either format costs about the same, a few hundred bytes of output and of processor work per file, and neither changes what is scanned",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::ScansAtOnce,
            scope: Scope::Threads,
            setting: "scans",
            kind: Kind::Threads,
            does: "How many files are scanned at once, at most 4096; `auto` is the cores this process may use, no more than that. `debar scan` starts fewer threads where `memory.budget` holds fewer of one scan's peaks. It never changes a result, only the order results are written in.",
            bound: Bound::Ceiling {
                bounds: "the threads scanning at once, and the files held open waiting for one",
                sizing: "each scan at once holds its own scan memory and one processor; twice this many files are held open, the walk's directories besides",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::WalkDepth,
            scope: Scope::Walk,
            setting: "depth",
            kind: Kind::BoundedCount {
                unit: "levels",
                default: DEFAULT_WALK_DEPTH,
            },
            does: "How many levels of directories below a path named `debar scan` walks into; a directory deeper than this is not walked, and gets an error record naming this setting.",
            bound: Bound::Ceiling {
                bounds: "the directories a walk holds open at once, one for each level",
                sizing: "each level holds two open file descriptors and a directory buffer of 32KiB",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WalkEntries,
            scope: Scope::Walk,
            setting: "entries",
            kind: Kind::Count {
                unit: "entries",
                default: Amount::Bounded(DEFAULT_WALK_ENTRIES),
            },
            does: "The most directory entries one walk lists, counting every entry of every directory it reads, skipped ones included; once it has, each directory it is inside and each path named and not yet walked gets an error record naming this setting, and the walk ends.",
            bound: Bound::Ceiling {
                bounds: "the entries one walk lists, so no directory holding millions of entries, and no tree of them, keeps a walk going without end",
                sizing: "each entry costs a few system calls, and a record when it is skipped; memory does not grow with it, as a walk holds one entry of each open directory at a time",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WalkOneFilesystem,
            scope: Scope::Walk,
            setting: "one-filesystem",
            kind: Kind::Switch { default: false },
            does: "Whether a walk stays on the filesystem of the path named; when true, a file or directory on another filesystem, such as one mounted inside the tree, is neither opened nor entered, and gets a skipped record with the reason `other-filesystem`. A filesystem is told apart by the device number the system reports for it, so each btrfs subvolume counts as a filesystem of its own, and a FUSE or overlay filesystem can report numbers that mislead it.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WalkFollowFileLinks,
            scope: Scope::Walk,
            setting: "follow-file-links",
            kind: Kind::Switch { default: false },
            does: "Whether a walk follows a symbolic link met inside a directory that leads to a file, and scans that file under the link's path; when false, the link gets a skipped record with the reason `link`. A link named on the command line is always followed. A confined scan reads the file only where it lies beneath a path named or in the image's directory, and gives the link an error record otherwise; name the file's own path too to scan it. Leave this false for a tree others can write in: a link there chooses which file is scanned, any this user may read when unconfined.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WalkFollowDirectoryLinks,
            scope: Scope::Walk,
            setting: "follow-directory-links",
            kind: Kind::Switch { default: false },
            does: "Whether a walk follows a symbolic link met inside a directory that leads to a directory, and walks it under the link's path; when false, the link gets a skipped record with the reason `link`. A directory the walk is already inside, reached through a link or a bind mount, is never entered again, and gets a skipped record with the reason `loop`. A link named on the command line is always followed. A confined scan reads the directory only where it lies beneath a path named or in the image's directory, and gives the link an error record otherwise; name the directory's own path too to scan it. Leave this false for a tree others can write in: a link there chooses which directory is scanned, any this user may read when unconfined.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::WalkExclude,
            scope: Scope::Walk,
            setting: "exclude",
            kind: Kind::ExcludedPaths,
            does: "A regular expression, matched against each path as the walk writes it, starting from the path named: a relative path named gives relative paths, which a pattern anchored at `/`, such as `^/home`, never matches. A file or directory met inside a directory whose path it matches anywhere is neither opened nor entered, and gets a skipped record with the reason `excluded`. Join several with `|`. An empty one is refused: `none` leaves out nothing. A path named on the command line is walked whatever it matches. When it leaves the whole run no file to scan, `debar scan` says so and exits 2, not 0; when it leaves none under one of several paths, `debar scan` names that path.",
            bound: Bound::Ceiling {
                bounds: "the paths a walk reaches",
                sizing: "each entry's path is matched once, in time that grows with its length; a directory excluded spares the walk everything beneath it",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::SpillDirectory,
            scope: Scope::Spill,
            setting: "directory",
            kind: Kind::Directory {
                default: DEFAULT_SPILL_DIRECTORY,
            },
            does: "The directory in which Debar makes its private spill directory, under a random name only this user may enter, for the produced bytes a scan cannot hold in memory. `debar scan` makes it before it confines itself, so that a confined scan can spill; elsewhere nothing is made there until a scan first spills. A walk over a path that holds it passes it over. `/var/tmp` is kept on disk, where `/tmp` is often memory.",
            bound: Bound::Ceiling {
                bounds: "the filesystem that holds the bytes scans spill",
                sizing: "that filesystem needs room for what scans spill at once; where it is kept in memory, the spill is memory beside the scans' own",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::SpillSpace,
            scope: Scope::Spill,
            setting: "space",
            kind: Kind::SpillSpace,
            does: "The most produced bytes one scan keeps beyond `memory.produced-bytes`, sealed in its spill in `spill.directory`, counted in whole steps of 16MiB of content, each 16,842,752 bytes on disk. Content a format module produces that would take the scan's kept bytes past `memory.produced-bytes` and those steps together is not kept: it and the rest of the object it was found in are not scanned, `spill-space` is named among the limits reached and the scan is not complete, at the same point on every run, whatever is held in memory or spilled. `auto`, the default, is resolved once at start. It is one scan's worst case, which the limits on the scan's size, each file's size, depth and solid blocks set, but no more than an equal share of 7/8 of the free space this user has in `spill.directory` for each of the most scans that can run at once, in whole steps: `threads.scans`, or the number of one scan's peaks `memory.budget` holds where that is fewer. The eighth left over is for whatever else writes there. Where that share holds the worst case, it never refuses content. Where it does not, the resolved steps are the setting, and content past them is refused as above. With `spill.check-at-start` on, a share of less than one step for each scan refuses the start, naming the serverless recipe. `debar settings` prints the bytes it resolved to and where they came from, and the settings digest each result carries covers them. If the free space cannot be read, a scan refuses to start, naming why, and `debar settings` lists `auto` as unresolved, with the reason. Nothing is refused at `unbounded`, or while `memory.produced-bytes` is `unbounded`, since nothing is then spilled. It limits one scan: each scan a process runs at once has its own spill and its own `spill.space`, none shared, so the scans running at once can together take it once for each of them: at `auto` never more than 7/8 of the free space, since no more scans run at once than that holds, and with a size up to `threads.scans` times it.",
            bound: Bound::Ceiling {
                bounds: "the disk one scan's spill takes",
                sizing: "one scan's spill file grows to at most this, rounded down to whole steps, and by up to `memory.produced-bytes` more when other produced content holds that memory; each scan running at once has its own, so the disk for all of them is `threads.scans` times it; a lower value costs no processor time, and leaves content unscanned where a scan needs more",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::Live,
        },
        Setting {
            id: SettingId::SpillCheckAtStart,
            scope: Scope::Spill,
            setting: "check-at-start",
            kind: Kind::Switch { default: false },
            does: "Whether `debar scan` checks, before it scans, that this machine can hold one scan, and refuses to start, naming the serverless recipe in `docs/serverless.md`, when it cannot: it first makes its private spill directory in `spill.directory`, removing those that ended processes left there, such as one an earlier invocation killed at its time limit made, then refuses when the memory this process may use, the least of its control groups' limits and the machine's memory, is below one scan's peak at these settings for each of the most scans that can run at once under `threads.scans` and `memory.budget`, or cannot be read, or when `spill.directory` has less free space for this user than `spill.space` lets one scan's spill take, for each of those scans. At `auto`, `spill.space` and `memory.budget` are sized from what this machine has, so only a memory below one scan's peak, or a `spill.directory` that cannot give each scan one spill step, refuses. Neither check changes a result, only whether the scan starts. Off, the default, nothing is made or checked until a scan spills, and a shortage of free space is only warned of. The serverless recipe turns it on.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImagePath,
            scope: Scope::Image,
            setting: "path",
            kind: Kind::File {
                default: DEFAULT_IMAGE_PATH,
            },
            does: "The compiled image `debar update` publishes, by one rename of a whole generation's image over this path. It must be on the same filesystem as `update.directory`, in a folder only this user may write.",
            bound: Bound::Ceiling {
                bounds: "where the one published image is",
                sizing: "the image takes about twice its databases' size on disk, shared by a hard link with its generation",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::UpdateDirectory,
            scope: Scope::Update,
            setting: "directory",
            kind: Kind::Directory {
                default: DEFAULT_UPDATE_DIRECTORY,
            },
            does: "Where `debar update` keeps each generation (an image with the verified databases and the own databases it was built from) and its lock. It must be owned by this user and writable by no other. A generation built without a container the current image records (a database the source no longer serves, or an own container taken out of `update.own-databases`) is refused by every running scanner, and so is each later image, until the scanner is restarted.",
            bound: Bound::Ceiling {
                bounds: "the filesystem holding every generation",
                sizing: "each generation holds its image and the databases that changed; an update refuses to start without room for its downloads and for the image and account it compiles, each as large as `update.image-size`",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::OwnDatabases,
            scope: Scope::Update,
            setting: "own-databases",
            kind: Kind::OptionalDirectory,
            does: "A folder of the operator's own unsigned signature files, copied into each generation and compiled with the publisher's databases. They are taken from nowhere else. A folder that holds no database refuses the update, so leave this out when there are none. An update that publishes without a database of theirs the generation in use holds, or after this was left out, warns once, naming every one. A file-type database (`.ftm`) of theirs is refused when none of its entries loads; when no database lists a file magic, files are typed by the signature format's default types. It must be owned by this user and writable by no other. Taking a container out of this folder makes every running scanner refuse each later image until it is restarted, since a running scanner never moves to fewer databases. Loose files record no version, so an image with fewer loose signatures is still taken. Only names are compared, so an own unsigned container named like a signed database takes that database's place in the comparison.",
            bound: Bound::Ceiling {
                bounds: "the operator's own files compiled into each image",
                sizing: "each file is read whole, up to `update.download-size`, and copied into each generation",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::MinimumVersions,
            scope: Scope::Update,
            setting: "minimum-versions",
            kind: Kind::Versions,
            does: "The lowest version of each database `debar update` takes, beside the version the current generation holds and the one this release was tested with; a database below any of them is refused.",
            bound: Bound::Ceiling {
                bounds: "how far back a source may take a database",
                sizing: "it costs nothing; it only refuses",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::OptionalDatabases,
            scope: Scope::Update,
            setting: "optional-databases",
            kind: Kind::DatabaseNames,
            does: "The publisher's databases `debar update` may publish an image without. It refuses a set lacking any other, naming it: one that neither the folder or mirror it takes from offers nor the current generation holds, since every file only that database detects would scan clean. A database named here is still taken from the folder or mirror used if that offers it, but no further mirror is asked for it, and one the current generation holds is kept.",
            bound: Bound::Ceiling {
                bounds: "how many of the publisher's databases an image may lack",
                sizing: "it costs nothing; an image without a database is smaller and detects less",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::MaxAge,
            scope: Scope::Update,
            setting: "max-age",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_MAX_AGE_MILLISECONDS),
            },
            does: "The oldest the newest signed database in a set, and each database its publisher moves often (daily), may be for `debar update` to take the set, by the time its publisher signed it; `unbounded` takes a frozen set on purpose.",
            bound: Bound::Ceiling {
                bounds: "how stale a set of databases may be when it is taken",
                sizing: "it costs nothing; it only refuses",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::CompileMemory,
            scope: Scope::Update,
            setting: "compile-memory",
            kind: Kind::BoundedSize {
                default: DEFAULT_COMPILE_MEMORY,
                largest: LARGEST_COMPILE_MEMORY,
            },
            does: "The memory the compiler's own process may reserve; it sets this limit on itself before it reads a byte, and a compile that reaches it fails the update.",
            bound: Bound::Ceiling {
                bounds: "the address space of the compiler's process",
                sizing: "the compile of the official databases reserves most of it; it is returned when the compile ends",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::CompileTime,
            scope: Scope::Update,
            setting: "compile-time",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_COMPILE_TIME_MILLISECONDS),
            },
            does: "How long the compiler's process may run before `debar update` ends it and fails the update.",
            bound: Bound::Ceiling {
                bounds: "the time one compile may take",
                sizing: "the compile takes processor time in proportion to the databases' signatures",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::DownloadSize,
            scope: Scope::Update,
            setting: "download-size",
            kind: Kind::BoundedSize {
                default: DEFAULT_DOWNLOAD_SIZE,
                largest: LARGEST_DOWNLOAD_SIZE,
            },
            does: "The most bytes `debar update` reads from one source folder or mirror, every file it takes together; more fails the update. `update.own-databases` is a source of its own, and is given as much again.",
            bound: Bound::Ceiling {
                bounds: "the bytes taken in from one source folder",
                sizing: "memory: each file taken is held while it is verified; disk: the private staging folder holds what every source gave until the update ends",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::DownloadTime,
            scope: Scope::Update,
            setting: "download-time",
            kind: Kind::DurationFromOne {
                default: Amount::Bounded(DEFAULT_DOWNLOAD_TIME_MILLISECONDS),
            },
            does: "How long `debar update` may take to list and read one source folder, or to download from one mirror, every file together; a listing, read or download still blocked then, as on a stalled shared filesystem or mirror, fails the update and releases its locks.",
            bound: Bound::Ceiling {
                bounds: "the time one source folder is taken in for",
                sizing: "a read left blocked holds one thread until it returns",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::Mirrors,
            scope: Scope::Update,
            setting: "mirrors",
            kind: Kind::WebAddresses,
            does: "The mirrors, in order, that `debar update` fetches whole databases from when it is not given `--from`: each serves the output of the publisher's mirroring tool over HTTP or HTTPS. A mirror that fails is tried `update.attempts` times before the next; one that asks to be retried later is left alone until the time it names, at most a day. Every database is verified by its publisher's signature, so HTTP is allowed. With none, `debar update` needs `--from FOLDER`.",
            bound: Bound::Ceiling {
                bounds: "the places `debar update` fetches databases from, tried in order",
                sizing: "each mirror's downloads take at most `update.download-size` and `update.download-time`, `update.attempts` times",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::Proxy,
            scope: Scope::Update,
            setting: "proxy",
            kind: Kind::OptionalWebAddress,
            does: "The HTTP proxy `debar update` reaches every mirror through, by a CONNECT tunnel, named by its scheme, host and port. Its user and password are read only from the file `proxy-credentials` in `update.directory`, one line of user:password that no other user may read or write; with it, the proxy must be reached over https:// or on this machine, or the update is refused at start, so the password never crosses a network in clear.",
            bound: Bound::Ceiling {
                bounds: "the one host every request to a mirror goes through",
                sizing: "it costs nothing beyond the downloads it carries",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::Attempts,
            scope: Scope::Update,
            setting: "attempts",
            kind: Kind::BoundedCountFromOne {
                unit: "attempts",
                default: DEFAULT_ATTEMPTS,
            },
            does: "How many times `debar update` tries one mirror that fails before it goes to the next in `update.mirrors`.",
            bound: Bound::Ceiling {
                bounds: "the attempts on one mirror",
                sizing: "each attempt takes at most `update.download-time` and `update.download-size`",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ConnectTimeout,
            scope: Scope::Update,
            setting: "connect-timeout",
            kind: Kind::DurationFromOne {
                default: Amount::Bounded(DEFAULT_CONNECT_TIMEOUT_MILLISECONDS),
            },
            does: "How long `debar update` may take to resolve a mirror's or proxy's name and connect to it.",
            bound: Bound::Ceiling {
                bounds: "the time one connection takes to set up",
                sizing: "a name still resolving then holds one thread until it returns",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ReceiveTimeout,
            scope: Scope::Update,
            setting: "receive-timeout",
            kind: Kind::DurationFromOne {
                default: Amount::Bounded(DEFAULT_RECEIVE_TIMEOUT_MILLISECONDS),
            },
            does: "How long a download from a mirror may receive less than one byte a second before `debar update` ends it, as a mirror that stalls; the attempt fails and the next is made.",
            bound: Bound::Ceiling {
                bounds: "the time a download may stall",
                sizing: "it costs nothing; it only ends a stalled download",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImageSize,
            scope: Scope::Update,
            setting: "image-size",
            kind: Kind::BoundedSize {
                default: DEFAULT_IMAGE_SIZE,
                largest: LARGEST_IMAGE_SIZE,
            },
            does: "The largest image `debar update` accepts. The compiler refuses a larger image before writing it, and cannot write any file larger, so a compile that would fails the update. An update refuses to start without room for its downloads and twice this much, for the image and the account the compile writes. Where the image is copied before it is mapped, `image.largest-copied` follows it at `auto`; given a size of its own, keep it no smaller than this, or an image the update accepts could be refused at start.",
            bound: Bound::Ceiling {
                bounds: "the size of each file the compile writes, the image among them",
                sizing: "the official databases compile to an image of about 493MiB; each generation holds one image",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::KeepPrevious,
            scope: Scope::Update,
            setting: "keep-previous",
            kind: Kind::BoundedCount {
                unit: "generations",
                default: DEFAULT_KEEP_PREVIOUS,
            },
            does: "How many earlier generations `debar update` keeps beside the current one, the newest first, so the operator's own infrastructure can put one back at `image.path` to recover from a bad update, restarting its scanners, which never move back to older or fewer databases on their own; after each publish it removes every other generation in `update.directory`, an unpublished one left by a crash among them, unless `update.keep-replaced-images-for` still keeps it.",
            bound: Bound::Ceiling {
                bounds: "the generations kept in `update.directory`",
                sizing: "each generation holds its image, about 493MiB for the official databases, and the databases that changed",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::KeepReplacedImagesFor,
            scope: Scope::Update,
            setting: "keep-replaced-images-for",
            kind: Kind::DurationOfAtLeast {
                default: Amount::Bounded(DEFAULT_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS),
                least: LEAST_KEEP_REPLACED_IMAGES_FOR_MILLISECONDS,
            },
            does: "With `image.shared-folder-written-only-by-updater` on, how long `debar update` keeps a generation after a newer image replaced its image at `image.path`, whatever `update.keep-previous` says, so that a scanner on another host still using the replaced image is never left mapping a removed file. The default outlasts a scanner's next look for a newer image and its longest scan, and a warm serverless function that checks for a newer image as each invocation starts. It takes no less than 15min, the longest a serverless invocation runs, and with the folder declared shared Debar refuses to start unless `image.check-interval` is at most a tenth of it. `unbounded` removes nothing by time. With the setting off it has no effect, since a scanner on this host keeps a removed image whole until it lets it go.",
            bound: Bound::Ceiling {
                bounds: "how long a replaced image stays in a shared folder for the scanners still using it",
                sizing: "disk: each generation kept holds its image, about 493MiB for the official databases, so where a new image is published every 2 hours the default keeps about three more images; memory and processor: none",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ProgramProofDatabaseSteps,
            scope: Scope::Update,
            setting: "program-proof-database-steps",
            kind: Kind::BoundedCount {
                unit: "steps",
                default: DEFAULT_PROGRAM_PROOF_DATABASE_STEPS,
            },
            does: "How many steps the proofs that signature programs are inert may take together for all the programs of one database file. Each program's proof is given fixed shares of it, so that one hostile program cannot take it all: 1/64 of it in all, 1/262,144 of it for each instruction of the program, and as many known values held at once as 1/1,024 of it. A program whose proof would pass its share, or what is left, is not proven inert, so where Debar cannot run it yet either, one of yours refuses the update, as update.skip-unsupported-signatures says, and any other is named by a scan where it could have run, as a program left unrun.",
            bound: Bound::Ceiling {
                bounds: "the processor time the proofs of one database file take, while the compile runs",
                sizing: "processor: at the default, at most a few seconds a database file, within `update.compile-time`; the official databases' proofs take 14,517 steps in all, the longest 2,601; memory: about 40 bytes for each known value held, 2.5MiB at the default for one program at a time, within `update.compile-memory`; the official databases' proofs hold at most 1,797; disk: none",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::SecurityCatalogueSteps,
            scope: Scope::Update,
            setting: "security-catalogue-steps",
            kind: Kind::BoundedCount {
                unit: "steps",
                default: DEFAULT_SECURITY_CATALOGUE_STEPS,
            },
            does: "How many steps one security catalogue (`.cat`) may take while `debar update` verifies its signature and reads what it lists. A catalogue that would take more trusts nothing, and the update names it; the rest of the databases compile as before.",
            bound: Bound::Ceiling {
                bounds: "the processor time one security catalogue takes, while the compile runs",
                sizing: "processor: spent only while an update compiles, for each catalogue on its own, at most a quarter of a second at the default; a catalogue that lists 1,000 files takes about 310,000 steps and one that lists 128,000, a file of 15 MB, about 35 million; memory: the catalogue itself and about 40 bytes for each file it lists, within `update.compile-memory`; disk: none",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::SkipUnsupportedSignatures,
            scope: Scope::Update,
            setting: "skip-unsupported-signatures",
            kind: Kind::Switch { default: false },
            does: "Whether `debar update` compiles an image without those signatures in `update.own-databases` that Debar does not support, such as YARA rules or a signature program that uses a call Debar does not answer yet (docs/signature-databases.md lists them). Off, the update is refused, naming each such file, and the image in use stays, since a scanner without them would call files clean that they would detect. On, they are never matched, and every scan result counts them and names the first files they were in. A signature the publisher signed that Debar does not support never refuses an update, so that the scanner keeps receiving the others: the update warns, naming it, and every scan result counts it.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::AllowExpiredDatabaseCertificates,
            scope: Scope::Update,
            setting: "allow-expired-database-certificates",
            kind: Kind::Switch { default: false },
            does: "Whether `debar update` uses a signature database signed with a certificate that has expired, or is not valid yet. Its publisher signs a database with a certificate, which other certificates vouch for up to the publisher's root; each has a first and a last moment it is valid. Off, a database is refused when any of them is out of date by this machine's clock at the moment of the update, naming the file, the dates and the clock's time, and the image in use stays. A clock set wrong refuses a good database, so look at the clock first. On, such a database is used all the same, and every update that uses it says so. Either way the signatures themselves must verify, up to the publisher's root. A database without a certificate, signed only in its own header, has no dates to judge. Certificates are never judged when a scan runs or opens an image, and those of `update.mirrors` and of scanned files are other matters.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ConfinementRequired,
            scope: Scope::Confinement,
            setting: "required",
            kind: Kind::Switch { default: true },
            does: "Whether Debar refuses to go on when the operating system cannot confine it. It is on unless the operator turns it off. `debar scan` confines itself once its image is mapped, so it can start no program, open no socket and reach no file but those under the image's directory and the paths named, read only, and its own private directory in `spill.directory`, takes no lock on a file, and refuses to start where the system lacks the filters (Landlock and seccomp on Linux; every other system lacks them), since a parser a crafted file exploits could otherwise reach anything this user can. `debar update` refuses to compile where the system cannot confine the compile, since an unconfined compiler that a crafted database exploits could open any file this user can, another process's memory among them. Off, each still confines itself wherever the system can, and goes on only where it cannot confine itself whole: there the scan writes a log line naming what the system lacks and each result says `unconfined`, and the update says the compile ran unconfined.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImageCopyDirectory,
            scope: Scope::Image,
            setting: "copy-directory",
            kind: Kind::Directory {
                default: DEFAULT_IMAGE_COPY_DIRECTORY,
            },
            does: "The directory into which Debar copies the image before mapping it, when the image is not on a local filesystem it maps in place from (ext2, ext3 or ext4, XFS, Btrfs, F2FS, ZFS or tmpfs): on overlay, whose lower layers may sit on a shared filesystem, and on NFS, SMB, FUSE, 9p, virtiofs or any other filesystem, another party could change or shorten the image while it is in use. A container that wants the image mapped in place bind-mounts the image's directory from a local host filesystem. The copy has no name, so no other process can reach it, and it is gone when Debar ends. It must be on one of the filesystems listed or on overlay, or the image is refused, naming it. Two settings map an image in place instead, each on the operator's word: `image.map-overlay-in-place` for an image on overlay, and `image.shared-folder-written-only-by-updater` for one on NFS, CephFS or Lustre. It may be the same directory as `spill.directory`, as by default: a confined `debar scan` writes nothing there but its own private spill directory, so it takes no newer image that would need a copy and keeps scanning with the image in use.",
            bound: Bound::Ceiling {
                bounds: "the filesystem that holds the copy of an image Debar does not map in place",
                sizing: "that filesystem needs room for two copies of the image for each Debar process using one: the copy in use, and the copy of a newer image taken while scans still hold the older one; an image on a listed filesystem is never copied",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImageLargestCopied,
            scope: Scope::Image,
            setting: "largest-copied",
            kind: Kind::Follows {
                followed: SettingId::ImageSize,
                taken: Taken::Size {
                    default: DEFAULT_LARGEST_IMAGE_COPIED,
                    largest: LARGEST_IMAGE_COPIED_TAKEN,
                },
            },
            does: "The largest image Debar copies into `image.copy-directory` before mapping it; a larger image is refused, naming both sizes, before anything is written there. Only the length the image's header declares is copied: an image longer or shorter than it declares is refused, and so is a copy the filesystem of `image.copy-directory` has no room for, naming the room needed and the room available. `auto`, the default, is the larger of 4GiB and `update.image-size`, so an image the updater accepts is never too large to copy. It takes no `unbounded`, and a value over 1 TiB is refused. An image on a filesystem Debar maps in place from is never copied, whatever its size.",
            bound: Bound::Ceiling {
                bounds: "the bytes one copy of the image takes in `image.copy-directory`, and the time copying them takes at each start",
                sizing: "each Debar process that copies the image takes up to this much space in `image.copy-directory`, twice that while it takes a newer image and scans still hold the older one, and copying takes time in proportion to the image's size",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImageMapOverlayInPlace,
            scope: Scope::Image,
            setting: "map-overlay-in-place",
            kind: Kind::Switch { default: false },
            does: "Maps an image on overlay in place instead of copying it into `image.copy-directory` first. From inside an overlay Debar cannot see which filesystem its lower layers sit on, so turning this on is the operator vouching that every lower layer holding the image is on local storage: a lower layer on a network or userspace filesystem could change or shorten the image while it is in use. It suits an image baked into a container image on local storage, where the image's directory cannot be bind-mounted from the host. Off, an image on overlay is copied at each start, which costs one copy of the image in time and in `image.copy-directory` space.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::ImageCheckInterval,
            scope: Scope::Image,
            setting: "check-interval",
            kind: Kind::Duration {
                default: Amount::Bounded(DEFAULT_IMAGE_CHECK_INTERVAL_MILLISECONDS),
            },
            does: "How often a running scanner looks, between scans, for a newer image at `image.path`: at most once in this time it reads the identity of the file there, and when that is not the file its image was opened from, it opens the newer image while scans go on and gives it to the scans that start after. It refuses, and reports, a newer image recording any database at a lower version than the image in use records it, or leaving out a database the image in use records, so a running scanner never moves back to older or fewer signatures; restart it to use such an image on purpose. A scan takes its image only once it holds the file it scans, a stream once it has received all of it, and lets it go when it gives its result, so a client sending a stream slowly or not at all never keeps an older image in use. A program built on Debar can also ask it to look at once. With `unbounded` it looks only when asked.",
            bound: Bound::Ceiling {
                bounds: "how long a running scanner goes on with an older image after a newer one is published",
                sizing: "each look reads the identity of one file; taking a newer image holds two images until the scans on the older one end, and an image copied before it is mapped takes a second copy's room in `image.copy-directory` meanwhile",
            },
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
        Setting {
            id: SettingId::SharedImageFolder,
            scope: Scope::Image,
            setting: "shared-folder-written-only-by-updater",
            kind: Kind::Switch { default: false },
            does: "Declares that the folder holding `image.path`, and `update.directory` beside it, is a shared folder on a network filesystem (NFS, as Amazon EFS serves it, CephFS or Lustre; an image on SMB is still copied, since its permission bits may come from the mount's options and not the server) that only `debar update` writes, as one user, and that every other host only reads, best by mounting it read-only. On, a scanner maps an image there in place instead of copying it into `image.copy-directory`. Since users differ between hosts, the image's owner need not be the scanner's user, but must own the image's folder, which must give no other user or group write permission; the image must still give no one write permission. As on any filesystem, its header and section directory are checked against their checksum as it is opened, and every section was checked against its own by `debar update` before it was published. Debar refuses to start unless `image.check-interval` is at most a tenth of `update.keep-replaced-images-for`, and a scanner whose newer image is refused moves the image it uses to a private copy in `image.copy-directory`. A refused rollback, such as an older or smaller image put back at `image.path`, so leaves each running scanner on its own private copy until it is restarted. While the network or its server is out, a scan reading the image waits, or on a soft mount ends with a bus error. Health and native results then say the image is mapped from a shared folder. `debar update` never changes a file it has written, and with this on it removes a replaced image only once `update.keep-replaced-images-for` has passed. Debar cannot check the declaration: another writer, or a host whose root can write the folder, could change or shorten the image while a scanner maps it. Off, an image on a network filesystem is copied before it is mapped.",
            bound: Bound::NotABound,
            per_request: PerRequest::NotAllowed,
            applies: Applies::AtRestart,
        },
    ]
}
