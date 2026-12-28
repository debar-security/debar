#![forbid(unsafe_code)]

mod anchor_steering;
mod backtracking_program;
mod builder;
mod byte_rarity;
mod certificate_rules;
mod container_signatures;
mod engine_alerts;
mod engine_features;
mod expression_automata;
mod expression_survey;
mod expression_text;
mod expression_tree;
mod fuse_filter;
mod hash_partition;
mod icon_signatures;
mod image;
mod inner_text;
mod layout;
mod listed_enum;
mod logical_expression;
mod logical_group;
mod macro_subsignatures;
mod matching_counts;
mod model;
mod most_at_one_start;
mod names;
mod object_kind;
mod object_kinds;
mod pattern_group;
mod pattern_program;
mod plug_in_subsignatures;
mod record_codec;
mod required_run;
mod required_text;
mod seconds_since_the_epoch;
mod selection_filters;
mod signature_programs;
mod signatures_left_out;
mod switched_off;
mod top_level_domains;
mod type_magic;
mod unwanted_categories;
mod url_rules;
mod what_may_follow;
mod x86_instruction_records;

pub use backtracking_program::{
    BacktrackingNotCompiled, BacktrackingProgram, BacktrackingProgramMalformed,
    DEEPEST_NESTED_ASSERTION, Instruction as BacktrackingInstruction, LARGEST_BACKTRACKING_PROGRAM,
    LookInstruction, MOST_CAPTURE_GROUPS, RepeatedByte, compile_backtracking,
};
pub use builder::{BuildError, HashBucket, HashEntryId, ImageBuilder};
pub use byte_rarity::rarity_of_any_byte;
pub use certificate_rules::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateRules, CertificateTrust,
};
pub use container_signatures::{
    ContainerSignatureRecord, ContainerSignatures, ContainerSignaturesMalformed,
    EntryNameAutomaton, EntryNameExpression,
};
pub use engine_alerts::{EngineAlert, EngineAlerts, EngineAlertsMalformed};
pub use engine_features::{EngineFeature, EngineFeatures, EngineFeaturesMalformed};
pub use expression_automata::{
    AutomatonMalformed, InPlaceAutomaton, LARGEST_AUTOMATON_IN_IMAGE, LazyExpression,
    automaton_in_place, compile_text, compile_text_for_one_search, compile_text_lazily,
    compile_text_read_backwards,
};
pub use expression_tree::{
    Assertion, ExpressionTree, Greed, LookDirection, NeededByte, NeedsBacktracking, TreeRepetition,
    byte_set_hir,
};
pub use hash_partition::{HashPartition, HeldHashPartition, PartitionKey, PartitionMalformed};
pub use icon_signatures::{ICON_METRIC_POINTS, IconGroups, IconMetrics, IconPoint, IconSignature};
pub use image::{
    DECLARED_LENGTH_PREFIX_BYTES, DetectsOnlyWith, Image, ImageError, SectionExtent,
    SelectionShape, declared_image_length,
};
pub use inner_text::{ExpressionTexts, InnerText, RequiredText, texts_of};
pub use layout::SectionKind;
pub use logical_expression::{DEEPEST_EXPRESSION, ExpressionNotCompiled, MOST_SUBSIGNATURES};
pub use logical_group::{
    ConditionsRecord, LogicalGroup, LogicalGroupMalformed, LogicalSignatureId,
    LogicalSignatureRecord, MatchingPass, SubsignatureRecord, words_of_places_told_apart,
};
pub use macro_subsignatures::{
    Chain, ChainId, MacroBodyId, MacroObserver, MacroSubsignatures, MacrosMalformed, MeetingRun,
    PartDistance, RunEnd, SeenFor,
};
pub use matching_counts::MatchingCounts;
pub use model::{
    ByteBeside, ByteComparison, ByteEncoding, ByteOrder, ByteSet, Category, ContainerSignature,
    ContentSubsignature, ContextTest, CountComparison, CountTest, DatabaseRecord, Digest,
    DigestAlgorithm, ExecutableAnchor, Expression, ExpressionAnchoring, ExpressionForm,
    ExpressionMatches, HashPurpose, HashSignature, HashedSize, IconGroup, IconGroupNames,
    InclusiveRange, Indicator, KindCondition, LogicalConditions, LogicalOutcome, LogicalSignature,
    MACRO_GROUPS, MacroGroup, MacroSubsignature, MaskedByte, PartMemory, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, Provenance, RegularExpressionSubsignature,
    ReportWindows, Side, SignatureGroup, SignatureName, SignatureProgramId, SizeCondition,
    Subsignature, TypeFinding, UnwantedCategory, ValueComparison, WithItsOptionsSwitchedOff,
};
pub use names::NameId;
pub use object_kind::ObjectKind;
pub use object_kinds::{
    EmbeddedObject, FoundAtAnOffset, FoundBy, HeldStarts, Hosts, KindDescription, KindView,
    KindsMalformed, KindsNotBuilt, NormalisedTextTrusted, ObjectKinds, OffsetAction,
    OffsetsRecorded, OwnBytes, RecognitionRank, TextNormalisation, TypingRules, WideTextRetry,
};
pub use pattern_group::{
    AnchorTables, AnchoredProgram, GroupMalformed, LongAnchorFilter, LongAnchorTable, PatternGroup,
    PatternSignatureId, PatternSignatureRecord, ProgramId, RecordedOutcome, STARTS_PER_BLOCK,
    ShortAnchorBucket, ShortAnchorEntries, ShortAnchorEntriesView, ShortAnchorFilter,
    ShortAnchorSearch,
};
pub use pattern_program::{
    AnchorBytes, AnchorCase, AnchorNeighbours, ArmedAnchor, ContextView, Displacement,
    LONG_ANCHOR_LENGTH, MOST_NEIGHBOURS, MaskedRun, PatternNotCompiled, ProgramAnchor,
    ProgramHeader, ProgramMalformed, ProgramView, Runs, SHORT_ANCHOR_LENGTH, StepView, Steps,
    ascii_lowercase, set_in_sequence_contains,
};
pub use plug_in_subsignatures::{
    ComparisonRecord, ExpressionRecord, ExpressionTrigger, PlugInSubsignatures, PlugInsMalformed,
    PlugInsNotBuilt, RecordedForm,
};
pub use record_codec::RecordMalformed;
pub use required_run::{RequiredRun, RunLookedFor};
pub use required_text::{
    Alternative, PIECES_OF_AN_ALTERNATIVE, REQUIRED_PIECE_BYTES, RequiredPiece,
};
pub use seconds_since_the_epoch::{CivilTime, SecondsSinceTheEpoch};
pub use selection_filters::{FiltersMalformed, SelectionFilter};
pub use signature_programs::{
    Argument, ArgumentRange, Arguments, Arithmetic, BodyView, Comparison, ContentKinds,
    ContentScannedAs, DEFAULT_PROGRAM_PROOF_DATABASE_STEPS, DivisionOverflow, DocumentCall,
    DocumentPhaseAnswers, Fact, FactField, FactRegion, FunctionView, GlobalSpan, GlobalsView,
    HandBackAnswers, HookObjects, HookRules, HostAnswers, HostCall, IndexedProgram,
    Instruction as ProgramInstruction, InstructionKind, InstructionRecord, LARGEST_SECTION_RECORD,
    MOST_OPERAND_OFFSET, NameClasses, NumbersRecognised, Operand, OriginAnswers, PointerNumbering,
    PrefixClass, ProgramBody, ProgramCode, ProgramFunction, ProgramGlobals, ProgramIndex,
    ProgramKind, ProgramProofBounds, ProgramRecord, ProgramRules, ProgramsMalformed,
    ProgramsNotBuilt, SectionRecord, SettingBits, SettingInForce, SettingsAnswer, Shift,
    SignatureProgram, SignaturePrograms, Width, build as build_program_section,
};
pub use signatures_left_out::{LeftOutBecause, SignaturesLeftOut, first_and_how_many_more};
pub use switched_off::{SwitchedOffByALine, WhenSwitchedOff};
pub use top_level_domains::{TopLevelDomain, TopLevelDomains, TopLevelDomainsMalformed};
pub use type_magic::{MagicMalformed, MagicRule, MagicTable, TypeMagic};
pub use unwanted_categories::CategoriesMalformed;
pub use url_rules::{
    RecordedEnding, RecordedUrlPattern, UrlList, UrlPattern, UrlRule, UrlRuleRecord, UrlRules,
    UrlRulesNotBuilt, UrlVerdict,
};
pub use x86_instruction_records::{
    LARGEST_X86_INSTRUCTION_RECORD, X86_OPERATIONS, X86InstructionPlaces, X86InstructionRecord,
    X86OperandKindNumbers, X86OperandPlaces, X86OperandSizeNumbers, X86Operation,
    X86RegisterNumbers,
};
