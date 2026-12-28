#![forbid(unsafe_code)]

mod address_ending;
mod awake_programs;
mod backtracking_search;
mod byte_values;
mod certificate_rules;
mod chained_parts;
mod compiled_text_search;
mod container_entries;
mod digests;
mod ends_in_reach;
mod executable_icons;
mod executable_layout;
mod expression_search;
mod expression_threads;
mod far_reaching;
mod first_part_starts;
mod hash_lookup;
mod held_lists;
mod kept_for_links;
mod kept_in_order;
mod link_addresses;
mod link_check;
mod link_digests;
mod logical_state;
mod macro_turns;
mod matching_bounds;
mod matching_state_bound;
mod measured_cache;
mod part_ends;
mod pattern_scan;
mod places_counted;
mod places_marked;
mod plug_in_matching;
mod released_bytes;
mod report_windows;
mod room_for_finds;
mod scan_stop;
mod searched_work;
mod second_pass_search;
mod settled_bytes;
mod starts_around_texts;
mod starts_before_text;
mod starts_tried;
mod steps_met;
mod text_finder;
mod text_present;
mod texts_ahead;
mod types_found;

mod verification;
mod wanted_bytes;
mod ways_in_turn;
mod whole_object;
mod work_meter;

pub use backtracking_search::{
    BacktrackingBound, BacktrackingBounds, BacktrackingSearch, DEFAULT_LIVE_CHOICES,
    DEFAULT_STACK_ENTRIES, DEFAULT_STEPS_PER_START, backtracking_search,
};
pub use certificate_rules::{
    BlockedCertificates, BlockingRules, CertificateDetection, CertificateUses, EmbeddedCertificate,
    TrustingRule, TrustingRules,
};
pub use container_entries::{
    ContainerEntry, ContainerEntryError, ContainerSignatureTests, EntryTested,
};
pub use debar_platform::input::ObjectBytes;
pub use digests::{DigestNeed, DigestsInProgress, ObjectDigests};
pub use executable_icons::{IconLikeness, IconSpread, MeasuredIcon, MeasuredPoint};
pub use executable_layout::{ExecutableLayout, ExecutableSection, VersionInformationNeed};
pub use hash_lookup::{
    CataloguedFiles, HashDetection, HashSettings, Trust, WholeObjectDigestNeeds,
    catalogued_program_digest_need, catalogued_program_trust, executable_import_detections,
    executable_import_digest_need, executable_section_detections, executable_section_digest_need,
    whole_object_detections, whole_object_digest_need, whole_object_digest_needs,
    whole_object_trust, whole_object_trust_digest_need,
};
pub use link_check::{Link, LinkCheckError, LinkFinding, LinkFoundIn, LinkRules};
pub use logical_state::{
    LogicalEvent, LogicalFindings, ONE_RESCAN_OF_EACH_KIND_BYTES, ObjectContext, ProgramTrigger,
    SignatureOnIcons, SignatureOutcome, SubsignatureFacts, UnwantedCategories,
};
pub use matching_bounds::{
    BYTES_FOR_A_WAITING_CANDIDATE, DEFAULT_HELD_TYPE_FINDS, DEFAULT_WAITING_CANDIDATES,
    MatchingBounds,
};
pub use matching_state_bound::{
    DEFAULT_MATCHING_STATE_BYTES, MatchingStateUnreadable, largest_matching_state_bytes,
    one_pass_hits_bytes,
};
pub use pattern_scan::{
    GroupSelection, MatchedGroups, PatternDetection, PatternOutcomes, PatternRequest, PatternScan,
    PatternScanError, PatternSettings, Recording, ScanEnd, ScanProgress, SecondPassRoute,
    TypeFound, WholeObjectEnd, scan_object, scan_object_within,
    selection_tests_picture_fingerprints,
};
pub use places_marked::{Marking, PlacesMarked};
pub use released_bytes::ObjectSource;
pub use room_for_finds::DetectionsLeftUnlisted;
pub use scan_stop::{ScanStop, StopReason};
pub use second_pass_search::{DEFAULT_SECOND_PASS_PROGRAMS, largest_armed_search_bytes};
pub use types_found::{AdmitsBeyondTheReference, TypeFindsHeld};
pub use whole_object::{ChargedObjectBytes, DEFAULT_WHOLE_OBJECT_BYTES};
pub use work_meter::{
    ByteWork, CertificateWork, CipherWork, Codec, Decoded, DecodingWork, FourStreamsJoined,
    INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS, ImportWork, LzfseWork, PageStep, PictureCounts,
    RarFilter, ResourceWork, RichTextWork, SetupWork, SevenZipHeaderWork, TOUCH_MODEL_BYTES,
    UNITS_FOR_A_PAGE_OPENED_FROM_THE_SPILL, UnpackingStep, UnpackingSteps, WorkMeter, WorkSetAside,
};
