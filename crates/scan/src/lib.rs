#![forbid(unsafe_code)]

mod account_of_an_object;
mod archives_ending_the_object;
mod behind_the_end;
mod byte_store;
mod bytes_holding_nothing;
mod carried_bytes;
mod content_telling_nothing;
mod detection_name;
mod evidence;
mod extra_work;
mod finds_kept;
mod format_modules;
mod layers;
mod ledger;
mod limits_reached;
mod marked_encoding;
mod matched_content;
mod names_held_back;
mod not_scanned;
mod noted_by_offset;
mod object_bytes;
mod opened_stretches;
mod own_bytes;
mod peak_memory;
mod process_spill;
mod program_runs;
mod readings_of_other_parts;
mod report;
mod results_held;
mod room_for_names;
mod scan;
mod scan_end;
mod scan_time;
mod section_digests;
mod settings;
mod sightings;
mod texts_read;
mod typing;

pub use debar_formats::{
    DEFAULT_DEEPEST_RTF_OBJECT_DATA, DEFAULT_MOST_EXECUTABLE_IMPORTS, Limit, StoreFault,
    UnprovedExtraContent,
};
pub use debar_matching::{INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, ScanStop, StopReason};
pub use debar_platform::spill::Shortage;
pub use detection_name::DetectionName;
pub use format_modules::FormatModules;
pub use matched_content::{MatchedContent, ScanEnding, matched_content};
pub use not_scanned::{ContentNotScanned, NotScannedCause, SwitchedOff, WhatWasNotScanned};
pub use object_bytes::ObjectBytes;
pub use peak_memory::{BOOKKEEPING_BYTES_PER_OPEN_PAGE, PeakMemory, SCAN_FIXED_STATE_BYTES};
pub use process_spill::{DEFAULT_SPILL_DIRECTORY, ProcessSpill};
pub use report::{
    Completion, LayerId, LimitEvent, MadeOrder, ObjectFact, OmittedContent, Reported, ScanFailure,
    ScanReport, Verdict,
};
pub use scan::{
    FinishedObject, LARGEST_OBJECT_LEFT_UNSCANNED, ObjectObserver, Unobserved, scan,
    scan_for_a_comparison_report, scan_unless_stopped, scan_with_modules,
    scan_with_modules_unless_stopped,
};
pub use scan_time::{
    DEFAULT_LONGEST_CERTIFICATE_TRUST, DEFAULT_LONGEST_PROGRAM_TIME, DEFAULT_LONGEST_SCAN,
    SCAN_TIME_FOR_A_UNIT_OF_PROGRAM_WORK, ScanTime,
};
pub use settings::{
    CertificateTrust, DEFAULT_DEEPEST_LEVEL, DEFAULT_LARGEST_DECODER_HISTORY,
    DEFAULT_LARGEST_EMBEDDED_EXECUTABLE, DEFAULT_LARGEST_FILE, DEFAULT_LARGEST_PICTURE,
    DEFAULT_LARGEST_PROGRAM_STATE, DEFAULT_LARGEST_SCAN, DEFAULT_LARGEST_SOLID_BLOCKS,
    DEFAULT_LONGEST_ADDED_SCAN, DEFAULT_MOST_DECODED_SCRIPT_BYTES, DEFAULT_MOST_EXTRA_BYTES_HELD,
    DEFAULT_MOST_EXTRA_FILES, DEFAULT_MOST_FILES, DEFAULT_MOST_HELD_FOR_RESULTS,
    DEFAULT_MOST_ICON_GROUP_ENTRIES, DEFAULT_MOST_PRODUCED_BYTES_HELD,
    DEFAULT_MOST_PROGRAM_BUFFER_BYTES, DEFAULT_MOST_PROGRAM_WORK,
    DEFAULT_MOST_REGENERATED_READING_MEMORY, DEFAULT_MOST_SIGNATURE_TRUST_MEMORY,
    DEFAULT_MOST_UNCOUNTED_MODULE_OUTPUTS, DEFAULT_READ_AHEAD, DEFAULT_READS_OF_EACH_COUNTED_BYTE,
    DEFAULT_SECTION_HASH_BYTES_PER_OBJECT_BYTE, DeepestLevel, ExtraContentLimits, Facts,
    LARGEST_DECODER_HISTORY_TAKEN, Limits, MOST_EXTRA_BYTES_HELD_TAKEN, Matching,
    NotScannedRecords, ObjectSteps, PictureHashes, ReadAhead, ScanSettings, SignaturePrograms,
    SpillOfTheProcess, SpillSpace, SpillSpaceShortfall, StepsNeeded, UnsignedPrograms,
    ValidityMoment,
};
pub use sightings::{AlertClass, ContentRead, EntrySeen, Sight, Sighting};
pub use typing::{TypedFromFirstBytes, TypingError, kind_after_full_scan, kind_from_first_bytes};
