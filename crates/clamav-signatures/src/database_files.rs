use std::fmt;

use std::collections::BTreeMap;

use debar_certificates::{
    BlockingRules, CatalogueDigests, CatalogueRules, TrustingRules, WorkMeter, digests_listed_in,
    list_a_trusted_signer_signed,
};
use debar_clamav_update_rules::{
    CertificateDatesRule, DatabaseAllowedOutOfDate, DetachedSignatureFile,
    DetachedSignatureFileTooLong, detached_signature_beside, is_a_detached_signature_file,
};
use debar_image::{
    BuildError, Category, CertificateRule, CertificateTrust, ContainerSignature,
    DEFAULT_SECURITY_CATALOGUE_STEPS, DatabaseRecord, EngineFeature, HashEntryId, HashPurpose,
    HashSignature, HashedSize, IconGroups, ImageBuilder, LogicalOutcome, LogicalSignature,
    MagicTable, NormalisedTextTrusted, ObjectKind, PartMemory, Pattern, PatternElement,
    PatternOutcome, PatternSignature, Placement, ProgramKind, ProgramProofBounds, ReportWindows,
    SecondsSinceTheEpoch, SignatureGroup, SignatureProgram, Subsignature, SwitchedOffByALine,
    TextNormalisation, TypeFinding, UnwantedCategory,
};

use crate::account::{
    Account, CatalogueNotTrusted, DamagedDocument, FileAccount, LineOutcome,
    NamedCatalogueNotTrusted, ProgramAccount, ProgramReadiness,
};
use crate::archive_entry_lines::{self, MalformedArchiveEntryLine};
use crate::certificate_lines::{
    CertificateFile, CertificateRulesInForce, MalformedCertificateLine, ReadCertificateLine,
};
use crate::container::{self, ContainerError, ContainerKind, Member};
use crate::container_lines::{self, MalformedContainerLine, ReadContainerLine};
use crate::default_file_types::default_file_types;
use crate::engine_alert_names::name_engine_alerts;
use crate::engine_switches::{
    CATALOGUES, CERTIFICATES, EngineSwitches, MalformedSwitchLine, PHISHING_ENGINE, ReadSwitchLine,
    SwitchModule,
};
use crate::extended_lines::{self, MalformedExtendedLine, ReadExtendedLine};
use crate::file_type_lines::{self, MagicTarget, MalformedFileTypeLine, ReadFileTypeLine};
use crate::hash_duplicates::entries_not_reported;
use crate::hash_lines::{FieldOrder, HashFile, MalformedLine, ReadLine, read_line};
use crate::icon_lines::{self, MalformedIconLine, ReadIconLine};
use crate::ignore_list::{IgnoreList, MalformedIgnoreEntry};
use crate::indicator_documents::{is_space_in_c, read_document};
use crate::line_text::{lines, without_line_ending};
use crate::logical_lines::{self, LogicalLine, MalformedLogicalLine, ReadLogicalLine};
use crate::name_classes::indicator_named;
use crate::program_inertness::{self, DatabaseProofSteps};
use crate::program_lowering::{self, Lowering, ProgramNeed};
use crate::program_text::{
    MalformedProgram, ParsedProgram, ProgramSkip, ReadProgram, read_program,
};
use crate::top_level_domains::top_level_domains;
use crate::type_names::{
    GENERIC_GROUP, GROUPS_MATCHED_AGAINST_NORMALISED_TEXT, KINDS_FOUND_BEYOND_THE_REFERENCE,
    TEXT_TARGET_GROUP, TYPE_RECOGNITION_GROUP, describe_object_kinds,
};
use crate::url_lines::{self, MalformedUrlLine, ReadUrlLine, UrlFile, UrlRulesInForce};

const DEFAULT_FILE_TYPES: &str = "the signature format's default file types";
const UNOFFICIAL_SUFFIX: &str = ".UNOFFICIAL";
const LICENCE_MEMBER: &str = "COPYING";
const SCAN_WINDOW_LENGTH: u32 = 131_072;
const LATEST_PART_ENDS_REMEMBERED: u32 = 8;
const RANK_OF_PLAIN_BYTES: u8 = 0;
const RANK_OF_OTHER_BODIES: u8 = 1;

pub struct DatabaseFile<'a> {
    pub name: &'a str,
    pub contents: &'a [u8],
}

#[derive(Debug)]
pub enum DatabaseError {
    Container {
        file: String,
        reason: ContainerError,
    },
    DetachedSignatureFileTooLong(DetachedSignatureFileTooLong),
    MalformedLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedLine,
    },
    MalformedExtendedLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedExtendedLine,
    },
    MalformedFileTypeLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedFileTypeLine,
    },
    MalformedLogicalLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedLogicalLine,
    },
    MalformedContainerLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedContainerLine,
    },
    MalformedArchiveEntryLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedArchiveEntryLine,
    },
    EmptyHashFile {
        file: String,
        member: Option<String>,
    },
    EmptyDatabaseFile {
        file: String,
        member: Option<String>,
    },
    NoFileTypeLoaded {
        file: String,
        member: Option<String>,
    },
    MalformedIgnoreEntry {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedIgnoreEntry,
    },
    MalformedSwitchLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedSwitchLine,
    },
    MalformedCertificateLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedCertificateLine,
    },
    MalformedIconLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedIconLine,
    },
    MalformedUrlLine {
        file: String,
        member: Option<String>,
        line: usize,
        reason: MalformedUrlLine,
    },
    MalformedProgram {
        file: String,
        member: Option<String>,
        reason: MalformedProgram,
    },
    MalformedProgramTrigger {
        file: String,
        member: Option<String>,
        reason: MalformedLogicalLine,
    },
    ProgramTriggerNotLoaded {
        file: String,
        member: Option<String>,
    },
    Image(BuildError),
}

impl fmt::Display for DatabaseError {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let place = |file: &str, member: &Option<String>| match member {
            Some(member) => format!("{file}, member {member}"),
            None => file.to_owned(),
        };
        match self {
            Self::Container { file, reason } => write!(formatter, "{file}: {reason}"),
            Self::DetachedSignatureFileTooLong(refused) => write!(formatter, "{refused}"),
            Self::MalformedLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedExtendedLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedFileTypeLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedLogicalLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedContainerLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedArchiveEntryLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::EmptyHashFile { file, member } | Self::EmptyDatabaseFile { file, member } => {
                write!(formatter, "{} is empty", place(file, member))
            }
            Self::NoFileTypeLoaded { file, member } => write!(
                formatter,
                "{} holds no file type that loads",
                place(file, member)
            ),
            Self::MalformedIgnoreEntry {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedSwitchLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedCertificateLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedIconLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedUrlLine {
                file,
                member,
                line,
                reason,
            } => write!(formatter, "{} line {line}: {reason}", place(file, member)),
            Self::MalformedProgram {
                file,
                member,
                reason,
            } => write!(
                formatter,
                "{}: the signature program: {reason}",
                place(file, member)
            ),
            Self::MalformedProgramTrigger {
                file,
                member,
                reason,
            } => write!(
                formatter,
                "{}: the signature program's trigger: {reason}",
                place(file, member)
            ),
            Self::ProgramTriggerNotLoaded { file, member } => write!(
                formatter,
                "{}: the signature program's trigger is outside the functionality level, but the program is not",
                place(file, member)
            ),
            Self::Image(reason) => write!(formatter, "{reason}"),
        }
    }
}

impl std::error::Error for DatabaseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Container(ContainerKind),
    IgnoreList,
    Switches,
    CertificateRules,
    SecurityCatalogue,
    Icons,
    UrlRules(UrlFile),
    Programs,
    Hashes(HashFile),
    Basic,
    Extended(Category),
    ExtendedWithPagesAsWritten,
    FileTypes,
    Logical(Category),
    ContainerSignatures,
    ArchiveEntries(ObjectKind),
    Indicators,
    NotYetCompiled(&'static str),
}

const SECTION_HASHES: [&str; 2] = [
    "executable section hashes",
    "executable section hashes, potentially unwanted",
];

const IMPORT_HASHES: &str = "import table hashes";

const fn hashes(purpose: HashPurpose, category: Category, field_order: FieldOrder) -> FileKind {
    FileKind::Hashes(HashFile {
        purpose,
        category,
        field_order,
    })
}

const WHOLE_OBJECT: FileKind = hashes(
    HashPurpose::WholeObjectDetection,
    Category::Malware,
    FieldOrder::HashSizeName,
);
const WHOLE_OBJECT_UNWANTED: FileKind = hashes(
    HashPurpose::WholeObjectDetection,
    Category::PotentiallyUnwanted,
    FieldOrder::HashSizeName,
);
const SECTION: FileKind = hashes(
    HashPurpose::ExecutableSectionDetection,
    Category::Malware,
    FieldOrder::SizeHashName,
);
const SECTION_UNWANTED: FileKind = hashes(
    HashPurpose::ExecutableSectionDetection,
    Category::PotentiallyUnwanted,
    FieldOrder::SizeHashName,
);
const IMPORTS: FileKind = hashes(
    HashPurpose::ExecutableImportDetection,
    Category::Malware,
    FieldOrder::HashSizeName,
);
const TRUST: FileKind = hashes(
    HashPurpose::WholeObjectTrust,
    Category::Malware,
    FieldOrder::HashSizeName,
);

const FILE_KINDS: [(&str, FileKind); 38] = [
    ("cvd", FileKind::Container(ContainerKind::HeaderSigned)),
    ("cld", FileKind::Container(ContainerKind::IndexSigned)),
    ("ign", FileKind::IgnoreList),
    ("ign2", FileKind::IgnoreList),
    ("hdb", WHOLE_OBJECT),
    ("hsb", WHOLE_OBJECT),
    ("hdu", WHOLE_OBJECT_UNWANTED),
    ("hsu", WHOLE_OBJECT_UNWANTED),
    ("mdb", SECTION),
    ("msb", SECTION),
    ("mdu", SECTION_UNWANTED),
    ("msu", SECTION_UNWANTED),
    ("fp", TRUST),
    ("sfp", TRUST),
    ("cat", FileKind::SecurityCatalogue),
    ("cbc", FileKind::Programs),
    ("cdb", FileKind::ContainerSignatures),
    ("cfg", FileKind::Switches),
    ("crb", FileKind::CertificateRules),
    ("cud", FileKind::Container(ContainerKind::Unsigned)),
    ("db", FileKind::Basic),
    ("ftm", FileKind::FileTypes),
    ("gdb", FileKind::UrlRules(UrlFile::Monitored)),
    ("idb", FileKind::Icons),
    ("imp", IMPORTS),
    ("ioc", FileKind::Indicators),
    ("ldb", FileKind::Logical(Category::Malware)),
    ("ldu", FileKind::Logical(Category::PotentiallyUnwanted)),
    ("ndb", FileKind::Extended(Category::Malware)),
    ("ndu", FileKind::Extended(Category::PotentiallyUnwanted)),
    ("pdb", FileKind::UrlRules(UrlFile::Monitored)),
    ("pwdb", FileKind::NotYetCompiled("archive passwords")),
    ("rmd", FileKind::ArchiveEntries(ObjectKind::Rar)),
    ("sdb", FileKind::ExtendedWithPagesAsWritten),
    ("wdb", FileKind::UrlRules(UrlFile::Allowed)),
    ("yar", FileKind::NotYetCompiled(YARA_RULES)),
    ("yara", FileKind::NotYetCompiled(YARA_RULES)),
    ("zmd", FileKind::ArchiveEntries(ObjectKind::Zip)),
];

const NOT_SIGNATURES: &str = "not signatures";
const YARA_RULES: &str = "YARA rules";
const INDICATORS_IN_ANOTHER_ENCODING: &str =
    "indicators of compromise in an encoding Debar does not read";
const CHARACTERS_A_NAME_REPLACES: [char; 10] = ['\\', '/', '?', '%', '*', ':', '|', '"', '<', '>'];
const LINE_COMMENT: &[u8] = b"//";
const BLOCK_COMMENT: &[u8] = b"/*";
const BLOCK_COMMENT_END: &[u8] = b"*/";

const LOADED_EARLY: [&str; 4] = ["daily.cld", "daily.cvd", "local.gdb", "daily.cfg"];
const LOADED_IN_NO_SET_ORDER: usize = LOADED_EARLY.len() + 2;

fn kind_of(name: &str) -> Option<FileKind> {
    let (_, extension) = name.rsplit_once('.')?;
    FILE_KINDS
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(extension))
        .map(|(_, kind)| *kind)
}

fn kind_description(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Container(ContainerKind::HeaderSigned | ContainerKind::IndexSigned) => {
            "signed container"
        }
        FileKind::Container(ContainerKind::Unsigned) => "unsigned container",
        FileKind::IgnoreList => "ignore list",
        FileKind::Switches => "engine switches",
        FileKind::CertificateRules => "certificate rules",
        FileKind::SecurityCatalogue => "security catalogue",
        FileKind::Icons => "icon signatures",
        FileKind::UrlRules(UrlFile::Monitored) => "monitored URL rules",
        FileKind::UrlRules(UrlFile::Allowed) => "allowed URL rules",
        FileKind::Programs => "signature programs",
        FileKind::Hashes(file) => match (file.purpose, file.category) {
            (HashPurpose::WholeObjectDetection, Category::Malware) => "whole-file hashes",
            (HashPurpose::WholeObjectDetection, Category::PotentiallyUnwanted) => {
                "whole-file hashes, potentially unwanted"
            }
            (HashPurpose::ExecutableSectionDetection, Category::Malware) => SECTION_HASHES[0],
            (HashPurpose::ExecutableSectionDetection, Category::PotentiallyUnwanted) => {
                SECTION_HASHES[1]
            }
            (HashPurpose::ExecutableImportDetection, _) => IMPORT_HASHES,
            (HashPurpose::WholeObjectTrust, _) => "false-positive hashes",
            (HashPurpose::CataloguedObjectTrust | HashPurpose::CataloguedProgramTrust, _) => {
                "security catalogue"
            }
        },
        FileKind::Basic => "basic signatures",
        FileKind::Extended(Category::Malware) => "extended signatures",
        FileKind::ExtendedWithPagesAsWritten => {
            "extended signatures, with web pages matched as written"
        }
        FileKind::Extended(Category::PotentiallyUnwanted) => {
            "extended signatures, potentially unwanted"
        }
        FileKind::FileTypes => "file types",
        FileKind::Logical(Category::Malware) => "logical signatures",
        FileKind::Logical(Category::PotentiallyUnwanted) => {
            "logical signatures, potentially unwanted"
        }
        FileKind::ContainerSignatures => "container signatures",
        FileKind::ArchiveEntries(_) => "archive entry signatures",
        FileKind::Indicators => "indicators of compromise",
        FileKind::NotYetCompiled(holds) => holds,
    }
}

fn load_priority(name: &str, kind: FileKind) -> usize {
    if kind == FileKind::IgnoreList {
        return 0;
    }
    if let Some(position) = LOADED_EARLY
        .iter()
        .position(|early| early.eq_ignore_ascii_case(name))
    {
        return position.saturating_add(1);
    }
    if name
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("crb"))
    {
        return LOADED_EARLY.len().saturating_add(1);
    }
    LOADED_IN_NO_SET_ORDER
}

pub fn compile(
    files: &[DatabaseFile<'_>],
    image: &mut ImageBuilder,
) -> Result<Account, DatabaseError> {
    compile_within(
        files,
        image,
        CompileBounds::DEFAULT,
        CertificateDatesRule::NO_CERTIFICATE_IS_VALID,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompileBounds {
    pub program_proofs: ProgramProofBounds,
    pub steps_per_catalogue: u64,
}

impl CompileBounds {
    pub const DEFAULT: Self = Self {
        program_proofs: ProgramProofBounds::DEFAULT,
        steps_per_catalogue: DEFAULT_SECURITY_CATALOGUE_STEPS,
    };
}

pub fn compile_within(
    files: &[DatabaseFile<'_>],
    image: &mut ImageBuilder,
    bounds: CompileBounds,
    dates: CertificateDatesRule,
) -> Result<Account, DatabaseError> {
    for group in GROUPS_MATCHED_AGAINST_NORMALISED_TEXT {
        image.match_group_against_normalised_text(group);
    }
    let mut account = Account::default();
    let mut databases: Vec<(&DatabaseFile<'_>, FileKind)> = Vec::new();
    let mut detached_signatures: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for file in files {
        if let Some(kind) = kind_of(file.name) {
            databases.push((file, kind));
        } else {
            if is_a_detached_signature_file(file.name) {
                detached_signatures.insert(file.name, file.contents);
            }
            account.not_databases.push(file.name.to_owned());
        }
    }
    databases.sort_by(|(left, left_kind), (right, right_kind)| {
        (load_priority(left.name, *left_kind), left.name)
            .cmp(&(load_priority(right.name, *right_kind), right.name))
    });
    let mut loader = Loader::new(image, account, bounds, dates);
    let mut catalogues = Vec::new();
    let mut read_before_any_catalogue = None;
    for (file, kind) in databases {
        if load_priority(file.name, kind) == LOADED_IN_NO_SET_ORDER {
            read_before_any_catalogue.get_or_insert_with(|| loader.read_so_far());
        }
        match kind {
            FileKind::SecurityCatalogue => catalogues.push(file),
            FileKind::Container(container_kind) => {
                loader.load_container(file, container_kind, &detached_signatures)?;
            }
            _ => loader.load(&Source::loose(file.name), kind, file.contents)?,
        }
    }
    let read_before = read_before_any_catalogue.unwrap_or_else(|| loader.read_so_far());
    for file in catalogues {
        loader.load_catalogue(&Source::loose(file.name), file.contents, read_before)?;
    }
    loader.finish()
}

fn holds_only_comments(rules: &[u8]) -> bool {
    let mut rest = rules;
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return true;
        }
        let end: &[u8] = if rest.starts_with(LINE_COMMENT) {
            b"\n"
        } else if rest.starts_with(BLOCK_COMMENT) {
            BLOCK_COMMENT_END
        } else {
            return false;
        };
        let inside = rest.get(BLOCK_COMMENT.len()..).unwrap_or_default();
        rest = match inside.windows(end.len()).position(|bytes| bytes == end) {
            Some(at) => inside
                .get(at.saturating_add(end.len())..)
                .unwrap_or_default(),
            None => return end == b"\n",
        };
    }
}

fn refuse_an_empty_file(source: &Source<'_>, contents: &[u8]) -> Result<(), DatabaseError> {
    if contents.is_empty() {
        return Err(DatabaseError::EmptyDatabaseFile {
            file: source.file_name(),
            member: source.member_name(),
        });
    }
    Ok(())
}

struct Source<'a> {
    file: &'a str,
    member: Option<&'a str>,
    official: bool,
    signed: bool,
}

impl<'a> Source<'a> {
    fn loose(file: &'a str) -> Self {
        Self {
            file,
            member: None,
            official: false,
            signed: false,
        }
    }

    fn file_name(&self) -> String {
        self.file.to_owned()
    }

    fn member_name(&self) -> Option<String> {
        self.member.map(str::to_owned)
    }
}

#[derive(Debug, Clone, Copy)]
struct ReadBefore {
    certificate_rules: usize,
    catalogues_on: bool,
}

struct Loader<'i> {
    image: &'i mut ImageBuilder,
    ignored: IgnoreList,
    pages: PagesMatched,
    account: Account,
    longest_parts: BTreeMap<SignatureGroup, u32>,
    normalised_text_trusted: NormalisedTextTrusted,
    hash_lines: Vec<LinePlace>,
    lines_needing_a_feature: Vec<(LinePlace, EngineFeature)>,
    switch_lines: BTreeMap<SwitchModule, SwitchLine>,
    magic: Vec<file_type_lines::MagicLine>,
    switches: EngineSwitches,
    certificate_rules: CertificateRulesInForce,
    icon_groups: Option<IconGroups>,
    url_rules: UrlRulesInForce,
    startup_program_loaded: bool,
    proof_steps: BTreeMap<String, DatabaseProofSteps>,
    bounds: CompileBounds,
    dates: CertificateDatesRule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PagesMatched {
    AsTheSwitchesSay,
    AsWrittenToo,
}

struct SwitchLine {
    file: String,
    member: Option<String>,
    line: u64,
}

#[derive(Clone, Copy)]
struct LinePlace {
    file: usize,
    line: usize,
}

impl<'i> Loader<'i> {
    fn new(
        image: &'i mut ImageBuilder,
        account: Account,
        bounds: CompileBounds,
        dates: CertificateDatesRule,
    ) -> Self {
        Self {
            image,
            ignored: IgnoreList::default(),
            pages: PagesMatched::AsTheSwitchesSay,
            account,
            longest_parts: BTreeMap::new(),
            normalised_text_trusted: NormalisedTextTrusted::WithItsTextAlone,
            hash_lines: Vec::new(),
            lines_needing_a_feature: Vec::new(),
            switch_lines: BTreeMap::new(),
            magic: Vec::new(),
            switches: EngineSwitches::default(),
            certificate_rules: CertificateRulesInForce::default(),
            icon_groups: None,
            url_rules: UrlRulesInForce::default(),
            startup_program_loaded: false,
            proof_steps: BTreeMap::new(),
            bounds,
            dates,
        }
    }

    fn finish(mut self) -> Result<Account, DatabaseError> {
        self.withdraw_unreported_duplicates()?;
        self.use_the_default_file_types_unless_a_file_magic_is_listed()?;
        self.recognise_kinds_beyond_the_reference()?;
        for magic in self.magic.iter().rev() {
            let table = match magic.target {
                MagicTarget::File => MagicTable::Files,
                MagicTarget::Partition => MagicTable::Partitions,
            };
            self.image
                .add_type_magic(table, magic.offset, &magic.magic, magic.found);
        }
        let generic_overlap = self
            .longest_parts
            .get(&GENERIC_GROUP)
            .copied()
            .unwrap_or(0)
            .max(
                self.longest_parts
                    .get(&TYPE_RECOGNITION_GROUP)
                    .copied()
                    .unwrap_or(0),
            );
        self.image
            .see_parts_beside(GENERIC_GROUP, TYPE_RECOGNITION_GROUP);
        let groups: Vec<SignatureGroup> = self.longest_parts.keys().copied().collect();
        for group in groups {
            let own = self.longest_parts.get(&group).copied().unwrap_or(0);
            self.image.set_report_windows(
                group,
                ReportWindows {
                    length: SCAN_WINDOW_LENGTH,
                    overlap: own.max(generic_overlap),
                },
            );
            self.image.set_part_memory(
                group,
                PartMemory::FirstAndLatestEnds {
                    latest: LATEST_PART_ENDS_REMEMBERED,
                },
            );
        }
        let enabled = self.switches.enabled_features();
        let pages_as_written = self.pages == PagesMatched::AsWrittenToo;
        describe_object_kinds(self.image, &enabled, pages_as_written);
        self.image.set_text_normalisation(TextNormalisation {
            normalised_in_pieces_of: SCAN_WINDOW_LENGTH.saturating_add(
                self.longest_parts
                    .get(&TEXT_TARGET_GROUP)
                    .copied()
                    .unwrap_or(0),
            ),
            of_texts_found_to_be_pages: pages_as_written,
            trusted: self.normalised_text_trusted,
        });
        name_engine_alerts(self.image).map_err(DatabaseError::Image)?;
        self.image.set_engine_features(&enabled);
        self.account_for_what_is_switched_off(&enabled);
        if !self.switches.runs_programs() {
            self.image.run_no_signature_program();
            self.account.programs.clear();
        }
        self.image
            .record_switched_off(self.account.switched_off.clone());
        for rule in self.certificate_rules.into_rules().into_iter().rev() {
            self.image.add_certificate_rule(rule);
        }
        if let Some(groups) = self.icon_groups.take() {
            self.image.set_icon_groups(groups);
        }
        let url_rules = if self.switches.is_on(PHISHING_ENGINE) {
            self.url_rules.into_rules()
        } else {
            Vec::new()
        };
        if !url_rules.is_empty() {
            self.image
                .set_top_level_domains(&top_level_domains())
                .map_err(DatabaseError::Image)?;
        }
        for rule in url_rules {
            self.image.add_url_rule(rule);
        }
        self.image
            .record_signatures_left_out(self.account.signatures_left_out());
        Ok(self.account)
    }

    fn withdraw_unreported_duplicates(&mut self) -> Result<(), DatabaseError> {
        let mut withdrawn: Vec<HashEntryId> = Vec::new();
        for bucket in self.image.hash_buckets_with_repeated_keys() {
            withdrawn.extend(entries_not_reported(&bucket));
        }
        withdrawn.sort();
        withdrawn.dedup();
        for id in &withdrawn {
            let place = usize::try_from(id.0)
                .ok()
                .and_then(|index| self.hash_lines.get(index))
                .copied()
                .ok_or(DatabaseError::Image(BuildError::TooManySignatures))?;
            if let Some(outcome) = self
                .account
                .files
                .get_mut(place.file)
                .and_then(|file| file.lines.get_mut(place.line))
            {
                *outcome = LineOutcome::ShadowedByDuplicate;
            }
        }
        self.image.withdraw_hash_signatures(withdrawn);
        Ok(())
    }

    fn load_container(
        &mut self,
        file: &DatabaseFile<'_>,
        kind: ContainerKind,
        detached_signatures: &BTreeMap<&str, &[u8]>,
    ) -> Result<(), DatabaseError> {
        let failed = |reason| DatabaseError::Container {
            file: file.name.to_owned(),
            reason,
        };
        let version = container::header_version(file.contents).map_err(failed)?;
        let signature_name = detached_signature_beside(file.name, version);
        let detached = detached_signatures
            .get(signature_name.as_str())
            .map(|contents| DetachedSignatureFile::new(&signature_name, contents))
            .transpose()
            .map_err(DatabaseError::DetachedSignatureFileTooLong)?;
        let container =
            container::open(file.contents, kind, detached, self.dates).map_err(failed)?;
        if let Some(certificate) = &container.allowed_out_of_date {
            self.account
                .allowed_out_of_date
                .push(DatabaseAllowedOutOfDate {
                    file: file.name.to_owned(),
                    certificate: certificate.clone(),
                });
        }
        self.image
            .add_database(DatabaseRecord {
                name: file
                    .name
                    .split_once('.')
                    .map_or(file.name, |(stem, _)| stem)
                    .to_owned(),
                version: container.header.version,
                declared_signature_count: container.header.signature_count,
                functionality_level: container.header.functionality_level,
                provenance: container.provenance,
                built: container
                    .authenticated_build_seconds()
                    .map(SecondsSinceTheEpoch),
            })
            .map_err(DatabaseError::Image)?;
        for member in &container.members {
            let source = Source {
                file: file.name,
                member: Some(&member.name),
                official: container.provenance.is_signed(),
                signed: container.provenance.is_signed(),
            };
            match member_kind(member) {
                Some(kind) => {
                    container.index.check(member).map_err(failed)?;
                    self.load(&source, kind, &member.contents)?;
                }
                None => self.account_every_line(
                    &source,
                    None,
                    &member.contents,
                    LineOutcome::NotASignature,
                ),
            }
        }
        Ok(())
    }

    fn load(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        match kind {
            FileKind::Hashes(hash_file) => self.load_hashes(source, hash_file, kind, contents),
            FileKind::Basic => {
                self.load_extended(source, kind, contents, extended_lines::read_basic_line)
            }
            FileKind::Extended(category) => {
                self.load_extended(source, kind, contents, |line, ignored| {
                    extended_lines::read_line(category, line, ignored)
                })
            }
            FileKind::ExtendedWithPagesAsWritten => {
                self.load_with_pages_as_written(source, kind, contents)
            }
            FileKind::FileTypes => self.load_file_types(source, kind, contents),
            FileKind::Logical(category) => self.load_logical(source, category, kind, contents),
            FileKind::ContainerSignatures => self.load_container_signatures(source, kind, contents),
            FileKind::ArchiveEntries(archive) => {
                self.load_archive_entry_signatures(source, archive, kind, contents)
            }
            FileKind::IgnoreList => self.load_ignore_list(source, kind, contents),
            FileKind::Switches => self.load_switches(source, kind, contents),
            FileKind::CertificateRules => self.load_certificate_rules(source, kind, contents),
            FileKind::SecurityCatalogue => {
                self.trust_nothing_through(source, CatalogueNotTrusted::InsideAContainer);
                Ok(())
            }
            FileKind::Icons => self.load_icons(source, kind, contents),
            FileKind::UrlRules(url_file) => self.load_url_rules(source, url_file, kind, contents),
            FileKind::Programs => self.load_program(source, kind, contents),
            FileKind::Indicators => self.load_indicators(source, kind, contents),
            FileKind::NotYetCompiled(YARA_RULES) if holds_only_comments(contents) => {
                self.account_every_line(source, Some(kind), contents, LineOutcome::Comment);
                Ok(())
            }
            FileKind::Container(_) | FileKind::NotYetCompiled(_) => {
                self.account_every_line(source, Some(kind), contents, LineOutcome::NotYetCompiled);
                Ok(())
            }
        }
    }

    fn load_ignore_list(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        self.ignored.add_file(contents).map_err(|malformed| {
            DatabaseError::MalformedIgnoreEntry {
                file: source.file_name(),
                member: source.member_name(),
                line: malformed.line,
                reason: malformed.reason,
            }
        })?;
        self.account_every_line(source, Some(kind), contents, LineOutcome::NotASignature);
        Ok(())
    }

    fn load_hashes(
        &mut self,
        source: &Source<'_>,
        hash_file: HashFile,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        if contents.is_empty() {
            return Err(DatabaseError::EmptyHashFile {
                file: source.file.to_owned(),
                member: source.member.map(str::to_owned),
            });
        }
        let mut outcomes = Vec::new();
        let mut unofficial_name = String::new();
        let file = self.account.files.len();
        for (index, line) in lines(contents).enumerate() {
            let read = read_line(hash_file, without_line_ending(line), &self.ignored).map_err(
                |reason| DatabaseError::MalformedLine {
                    file: source.file.to_owned(),
                    member: source.member.map(str::to_owned),
                    line: index.saturating_add(1),
                    reason,
                },
            )?;
            outcomes.push(match read {
                ReadLine::Comment => LineOutcome::Comment,
                ReadLine::OutsideFunctionalityLevel => LineOutcome::OutsideFunctionalityLevel,
                ReadLine::Ignored => LineOutcome::Ignored,
                ReadLine::NameNotText => LineOutcome::NeverReports,
                ReadLine::Signature(signature) => {
                    let name = if source.official {
                        signature.name
                    } else {
                        unofficial_name.clear();
                        unofficial_name.push_str(signature.name);
                        unofficial_name.push_str(UNOFFICIAL_SUFFIX);
                        &unofficial_name
                    };
                    if signature.category == Category::PotentiallyUnwanted {
                        self.image
                            .set_unwanted_category(name, unwanted_category_of(signature.name));
                    }
                    let id = self
                        .image
                        .add_hash_signature(&HashSignature {
                            purpose: signature.purpose,
                            category: signature.category,
                            size: signature.size,
                            digest: signature.digest,
                            name,
                            indicator: signature.indicator,
                        })
                        .map_err(DatabaseError::Image)?;
                    if usize::try_from(id.0).ok() != Some(self.hash_lines.len()) {
                        return Err(DatabaseError::Image(BuildError::TooManySignatures));
                    }
                    self.hash_lines.push(LinePlace { file, line: index });
                    LineOutcome::Compiled
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_indicators(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        let Ok(document) = read_document(contents) else {
            let holds = FileKind::NotYetCompiled(INDICATORS_IN_ANOTHER_ENCODING);
            self.account_every_line(source, Some(holds), contents, LineOutcome::NotYetCompiled);
            return Ok(());
        };
        let file = self.account.files.len();
        let named = name_of_a_document(source.member.unwrap_or(source.file));
        let suffix = if source.official {
            ""
        } else {
            UNOFFICIAL_SUFFIX
        };
        for (line, hash) in document.contents.iter().enumerate().rev() {
            let Some(hash) = hash else {
                continue;
            };
            let name = format!("{named}.{}{suffix}", hash.written);
            let id = self
                .image
                .add_hash_signature(&HashSignature {
                    purpose: HashPurpose::WholeObjectDetection,
                    category: Category::Malware,
                    size: HashedSize::Any,
                    digest: hash.digest,
                    name: &name,
                    indicator: indicator_named(&name),
                })
                .map_err(DatabaseError::Image)?;
            if usize::try_from(id.0).ok() != Some(self.hash_lines.len()) {
                return Err(DatabaseError::Image(BuildError::TooManySignatures));
            }
            self.hash_lines.push(LinePlace { file, line });
        }
        let mut outcomes: Vec<LineOutcome> = document
            .contents
            .iter()
            .map(|hash| match hash {
                Some(_) => LineOutcome::Compiled,
                None => LineOutcome::NotLoaded,
            })
            .collect();
        if !outcomes.contains(&LineOutcome::Compiled) {
            self.account.without_a_hash.push(match source.member {
                Some(member) => format!("{}, member {member}", source.file),
                None => source.file_name(),
            });
        }
        if let Some(unread) = document.unread {
            outcomes.extend(std::iter::repeat_n(LineOutcome::PastDamage, unread.lines));
            self.account.damaged.push(DamagedDocument {
                file: source.file_name(),
                member: source.member_name(),
                line: unread.from_line,
                damage: unread.damage,
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_extended(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
        read_line: impl for<'l> Fn(
            &'l [u8],
            &IgnoreList,
        ) -> Result<ReadExtendedLine<'l>, MalformedExtendedLine>,
    ) -> Result<(), DatabaseError> {
        refuse_an_empty_file(source, contents)?;
        let mut outcomes = Vec::new();
        let mut unofficial_name = String::new();
        for (index, line) in lines(contents).enumerate() {
            let read = read_line(without_line_ending(line), &self.ignored).map_err(|reason| {
                DatabaseError::MalformedExtendedLine {
                    file: source.file.to_owned(),
                    member: source.member.map(str::to_owned),
                    line: index.saturating_add(1),
                    reason,
                }
            })?;
            outcomes.push(match read {
                ReadExtendedLine::Comment => LineOutcome::Comment,
                ReadExtendedLine::Ignored => LineOutcome::Ignored,
                ReadExtendedLine::OutsideFunctionalityLevel => {
                    LineOutcome::OutsideFunctionalityLevel
                }
                ReadExtendedLine::TargetNotLoaded => LineOutcome::TargetNotLoaded,
                ReadExtendedLine::BodyNotRead => LineOutcome::NotLoaded,
                ReadExtendedLine::NeverReports(loaded) => {
                    self.lengthen(SignatureGroup(loaded.target), loaded.longest_part);
                    self.note_a_placement(loaded.target, loaded.category, loaded.placement);
                    LineOutcome::NeverReports
                }
                ReadExtendedLine::SeenByMacros(body) => {
                    self.lengthen(SignatureGroup(body.target), body.longest_part);
                    self.add_pattern(
                        SignatureGroup(body.target),
                        body.category,
                        Placement::Anywhere,
                        &body.pattern,
                        false,
                        PatternOutcome::SeenByMacros(body.group),
                    )?;
                    LineOutcome::NeverReports
                }
                ReadExtendedLine::Signature(signature) => {
                    let name = if source.official {
                        signature.name
                    } else {
                        unofficial_name.clear();
                        unofficial_name.push_str(signature.name);
                        unofficial_name.push_str(UNOFFICIAL_SUFFIX);
                        &unofficial_name
                    };
                    self.lengthen(SignatureGroup(signature.target), signature.longest_part);
                    self.note_a_placement(
                        signature.target,
                        signature.category,
                        signature.placement,
                    );
                    if signature.category == Category::PotentiallyUnwanted {
                        self.image
                            .set_unwanted_category(name, unwanted_category_of(signature.name));
                    }
                    self.add_pattern(
                        SignatureGroup(signature.target),
                        signature.category,
                        signature.placement,
                        &signature.pattern,
                        signature.plain_bytes,
                        PatternOutcome::Detection {
                            name,
                            indicator: signature.indicator,
                        },
                    )?;
                    LineOutcome::Compiled
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_logical(
        &mut self,
        source: &Source<'_>,
        category: Category,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        refuse_an_empty_file(source, contents)?;
        let mut outcomes = Vec::new();
        let mut unofficial_name = String::new();
        for (index, line) in lines(contents).enumerate() {
            let read = logical_lines::read_line(without_line_ending(line), &self.ignored).map_err(
                |reason| DatabaseError::MalformedLogicalLine {
                    file: source.file.to_owned(),
                    member: source.member.map(str::to_owned),
                    line: index.saturating_add(1),
                    reason,
                },
            )?;
            outcomes.push(match read {
                ReadLogicalLine::Comment => LineOutcome::Comment,
                ReadLogicalLine::Ignored => LineOutcome::Ignored,
                ReadLogicalLine::NameNotText(loaded) => {
                    self.lengthen(SignatureGroup(loaded.target), loaded.longest_part);
                    if loaded.holds_a_body_placed_before_the_end {
                        self.give_the_normalised_form_a_hash_of_its_own(loaded.target, category);
                    }
                    LineOutcome::NeverReports
                }
                ReadLogicalLine::OutsideFunctionalityLevel => {
                    LineOutcome::OutsideFunctionalityLevel
                }
                ReadLogicalLine::TargetNotLoaded => LineOutcome::TargetNotLoaded,
                ReadLogicalLine::NotLoaded => LineOutcome::NotLoaded,
                ReadLogicalLine::NotYetCompiled { loaded, .. } => {
                    self.lengthen(SignatureGroup(loaded.target), loaded.longest_part);
                    if loaded.holds_a_body_placed_before_the_end {
                        self.give_the_normalised_form_a_hash_of_its_own(loaded.target, category);
                    }
                    LineOutcome::NotYetCompiled
                }
                ReadLogicalLine::Signature(signature) => {
                    let name = if source.official {
                        signature.name.as_ref()
                    } else {
                        unofficial_name.clear();
                        unofficial_name.push_str(&signature.name);
                        unofficial_name.push_str(UNOFFICIAL_SUFFIX);
                        &unofficial_name
                    };
                    self.lengthen(SignatureGroup(signature.target), signature.longest_part);
                    if signature.holds_a_body_placed_before_the_end {
                        self.give_the_normalised_form_a_hash_of_its_own(signature.target, category);
                    }
                    if category == Category::PotentiallyUnwanted {
                        self.image
                            .set_unwanted_category(name, unwanted_category_of(&signature.name));
                    }
                    self.image
                        .add_logical_signature(&LogicalSignature {
                            group: SignatureGroup(signature.target),
                            category,
                            name,
                            indicator: signature.indicator,
                            outcome: LogicalOutcome::Detection,
                            expression: &signature.expression,
                            subsignatures: &signature.subsignatures,
                            conditions: &signature.conditions,
                        })
                        .map_err(DatabaseError::Image)?;
                    if let Some(needed) = feature_needed_by(&signature) {
                        self.lines_needing_a_feature.push((
                            LinePlace {
                                file: self.account.files.len(),
                                line: index,
                            },
                            needed,
                        ));
                    }
                    LineOutcome::Compiled
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_with_pages_as_written(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        self.load_extended(source, kind, contents, |line, ignored| {
            extended_lines::read_line(Category::Malware, line, ignored)
        })?;
        let a_signature_loaded = self.account.files.last().is_some_and(|file| {
            file.lines.iter().any(|line| {
                matches!(
                    line,
                    LineOutcome::Compiled | LineOutcome::NeverReports | LineOutcome::NotYetCompiled
                )
            })
        });
        if a_signature_loaded {
            self.pages = PagesMatched::AsWrittenToo;
        }
        Ok(())
    }

    fn load_container_signatures(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        refuse_an_empty_file(source, contents)?;
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let read = container_lines::read_line(without_line_ending(line), &self.ignored)
                .map_err(|reason| DatabaseError::MalformedContainerLine {
                    file: source.file_name(),
                    member: source.member_name(),
                    line: index.saturating_add(1),
                    reason,
                })?;
            outcomes.push(self.compile_container_line(source, read)?);
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_archive_entry_signatures(
        &mut self,
        source: &Source<'_>,
        archive: ObjectKind,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        refuse_an_empty_file(source, contents)?;
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let read =
                archive_entry_lines::read_line(archive, without_line_ending(line), &self.ignored)
                    .map_err(|reason| DatabaseError::MalformedArchiveEntryLine {
                    file: source.file_name(),
                    member: source.member_name(),
                    line: index.saturating_add(1),
                    reason,
                })?;
            outcomes.push(self.compile_container_line(source, read)?);
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn compile_container_line(
        &mut self,
        source: &Source<'_>,
        read: ReadContainerLine<'_>,
    ) -> Result<LineOutcome, DatabaseError> {
        let signature = match read {
            ReadContainerLine::Comment => return Ok(LineOutcome::Comment),
            ReadContainerLine::OutsideFunctionalityLevel => {
                return Ok(LineOutcome::OutsideFunctionalityLevel);
            }
            ReadContainerLine::Ignored => return Ok(LineOutcome::Ignored),
            ReadContainerLine::NeverReports => return Ok(LineOutcome::NeverReports),
            ReadContainerLine::Signature(signature) => signature,
        };
        let unofficial_name;
        let name = if source.official {
            signature.name
        } else {
            unofficial_name = format!("{}{UNOFFICIAL_SUFFIX}", signature.name);
            &unofficial_name
        };
        self.image
            .add_container_signature(&ContainerSignature {
                name,
                indicator: signature.indicator,
                container: signature.container,
                container_size: signature.container_size,
                entry_name: signature.entry_name,
                compressed_size: signature.compressed_size,
                real_size: signature.real_size,
                encrypted: signature.encrypted,
                position: signature.position,
                stated_check: signature.stated_check,
            })
            .map_err(DatabaseError::Image)?;
        Ok(LineOutcome::Compiled)
    }

    fn load_file_types(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        let mut outcomes = Vec::new();
        let mut loads_a_type = false;
        for (index, line) in lines(contents).enumerate() {
            let read = file_type_lines::read_line(without_line_ending(line)).map_err(|reason| {
                DatabaseError::MalformedFileTypeLine {
                    file: source.file.to_owned(),
                    member: source.member.map(str::to_owned),
                    line: index.saturating_add(1),
                    reason,
                }
            })?;
            loads_a_type |= read.loads_a_type();
            outcomes.push(self.compile_file_type(read)?);
        }
        if !loads_a_type {
            return Err(DatabaseError::NoFileTypeLoaded {
                file: source.file_name(),
                member: source.member_name(),
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn compile_file_type(&mut self, read: ReadFileTypeLine) -> Result<LineOutcome, DatabaseError> {
        Ok(match read {
            ReadFileTypeLine::Comment => LineOutcome::Comment,
            ReadFileTypeLine::OutsideFunctionalityLevel => LineOutcome::OutsideFunctionalityLevel,
            ReadFileTypeLine::OtherMode => LineOutcome::NotASignature,
            ReadFileTypeLine::NeverReports { longest_part } => {
                self.lengthen(TYPE_RECOGNITION_GROUP, longest_part);
                LineOutcome::NeverReports
            }
            ReadFileTypeLine::Magic(magic) => {
                self.magic.push(magic);
                LineOutcome::Compiled
            }
            ReadFileTypeLine::Recognition(recognition) => {
                self.lengthen(TYPE_RECOGNITION_GROUP, recognition.longest_part);
                self.add_pattern(
                    TYPE_RECOGNITION_GROUP,
                    Category::Malware,
                    recognition.placement,
                    &recognition.pattern,
                    recognition.plain_bytes,
                    PatternOutcome::TypeFound(TypeFinding {
                        found: recognition.found,
                        required: recognition.required,
                    }),
                )?;
                LineOutcome::Compiled
            }
        })
    }

    fn use_the_default_file_types_unless_a_file_magic_is_listed(
        &mut self,
    ) -> Result<(), DatabaseError> {
        if self
            .magic
            .iter()
            .any(|magic| magic.target == MagicTarget::File)
        {
            return Ok(());
        }
        for (index, file_type) in default_file_types().enumerate() {
            let read = file_type.map_err(|reason| DatabaseError::MalformedFileTypeLine {
                file: DEFAULT_FILE_TYPES.to_owned(),
                member: None,
                line: index.saturating_add(1),
                reason,
            })?;
            let outcome = self.compile_file_type(read)?;
            self.account.default_file_types.push(outcome);
        }
        Ok(())
    }

    fn record_every_line(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
        outcome: LineOutcome,
    ) {
        self.account_every_line(source, Some(kind), contents, outcome);
    }

    fn load_switches(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let line = without_line_ending(line);
            let read = self.switches.read_line(line).map_err(|reason| {
                DatabaseError::MalformedSwitchLine {
                    file: source.file_name(),
                    member: source.member_name(),
                    line: index.saturating_add(1),
                    reason,
                }
            })?;
            outcomes.push(match read {
                ReadSwitchLine::NotASwitch if line.first() == Some(&b'#') => LineOutcome::Comment,
                ReadSwitchLine::NotASwitch => LineOutcome::NotASignature,
                ReadSwitchLine::OutsideFunctionalityLevel => LineOutcome::OutsideFunctionalityLevel,
                ReadSwitchLine::Applied(module) => {
                    self.set_by(source, index, module);
                    LineOutcome::Compiled
                }
                ReadSwitchLine::AppliedButTurnsOnWhatDebarLacks(module) => {
                    self.set_by(source, index, module);
                    LineOutcome::NotYetCompiled
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn set_by(&mut self, source: &Source<'_>, index: usize, module: SwitchModule) {
        self.switch_lines.insert(
            module,
            SwitchLine {
                file: source.file_name(),
                member: source.member_name(),
                line: u64::try_from(index).unwrap_or(u64::MAX).saturating_add(1),
            },
        );
    }

    fn account_for_what_is_switched_off(&mut self, enabled: &[EngineFeature]) {
        self.account.switched_off = self
            .switches
            .turned_off()
            .filter_map(|(module, feature, debar)| {
                let set_by = self.switch_lines.get(&module)?;
                Some(SwitchedOffByALine {
                    feature,
                    debar,
                    file: set_by.file.clone(),
                    member: set_by.member.clone(),
                    line: set_by.line,
                })
            })
            .collect();
        let addresses_are_checked = self.switches.is_on(PHISHING_ENGINE);
        let described = |kind| [kind_description(kind)];
        for (is_on, kinds, left_as) in [
            (
                enabled.contains(&EngineFeature::ExecutableSectionHashes),
                &SECTION_HASHES[..],
                LineOutcome::SwitchedOff,
            ),
            (
                enabled.contains(&EngineFeature::ExecutableImportHashes),
                &[IMPORT_HASHES][..],
                LineOutcome::SwitchedOff,
            ),
            (
                self.switches.is_on(CERTIFICATES),
                &described(FileKind::CertificateRules)[..],
                LineOutcome::SwitchedOff,
            ),
            (
                addresses_are_checked,
                &described(FileKind::UrlRules(UrlFile::Monitored))[..],
                LineOutcome::SwitchedOff,
            ),
            (
                addresses_are_checked,
                &described(FileKind::UrlRules(UrlFile::Allowed))[..],
                LineOutcome::NotLoaded,
            ),
            (
                self.switches.runs_programs(),
                &described(FileKind::Programs)[..],
                LineOutcome::SwitchedOff,
            ),
        ] {
            if is_on {
                continue;
            }
            for file in &mut self.account.files {
                if kinds.contains(&file.kind) {
                    file.needs.clear();
                    for line in &mut file.lines {
                        if matches!(line, LineOutcome::Compiled | LineOutcome::NotYetCompiled) {
                            *line = left_as;
                        }
                    }
                }
            }
        }
        for (place, needed) in &self.lines_needing_a_feature {
            if !enabled.contains(needed)
                && let Some(outcome) = self
                    .account
                    .files
                    .get_mut(place.file)
                    .and_then(|file| file.lines.get_mut(place.line))
            {
                *outcome = LineOutcome::SwitchedOff;
            }
        }
    }

    fn load_certificate_rules(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        if !self.switches.is_on(CERTIFICATES) {
            self.record_every_line(source, kind, contents, LineOutcome::SwitchedOff);
            return Ok(());
        }
        let mut file = CertificateFile::default();
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let read = file
                .read_line(without_line_ending(line))
                .map_err(|reason| DatabaseError::MalformedCertificateLine {
                    file: source.file_name(),
                    member: source.member_name(),
                    line: index.saturating_add(1),
                    reason,
                })?;
            outcomes.push(match read {
                ReadCertificateLine::Comment => LineOutcome::Comment,
                ReadCertificateLine::OutsideFunctionalityLevel => {
                    LineOutcome::OutsideFunctionalityLevel
                }
                ReadCertificateLine::Rule(rule) => {
                    if self.certificate_rules.add_unless_repeated(rule) {
                        LineOutcome::Compiled
                    } else {
                        LineOutcome::ShadowedByDuplicate
                    }
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn read_so_far(&self) -> ReadBefore {
        ReadBefore {
            certificate_rules: self.certificate_rules.rules().len(),
            catalogues_on: self.switches.is_on(CATALOGUES) && self.switches.is_on(CERTIFICATES),
        }
    }

    fn load_catalogue(
        &mut self,
        source: &Source<'_>,
        contents: &[u8],
        read_before: ReadBefore,
    ) -> Result<(), DatabaseError> {
        let kind = FileKind::SecurityCatalogue;
        if !read_before.catalogues_on || !self.read_so_far().catalogues_on {
            self.record(source, Some(kind), vec![LineOutcome::SwitchedOff]);
            return Ok(());
        }
        let digests = match self.digests_vouched_for(contents, read_before) {
            Ok(digests) => digests,
            Err(refused) => {
                self.trust_nothing_through(source, refused);
                return Ok(());
            }
        };
        let file = self.account.files.len();
        let name = source.member.unwrap_or(source.file);
        let mut outcomes = Vec::new();
        for (purpose, vouched_for) in [
            (HashPurpose::CataloguedProgramTrust, &digests.programs),
            (HashPurpose::CataloguedObjectTrust, &digests.cabinets),
        ] {
            for digest in vouched_for {
                let id = self
                    .image
                    .add_hash_signature(&HashSignature {
                        purpose,
                        category: Category::Malware,
                        size: HashedSize::Any,
                        digest: *digest,
                        name,
                        indicator: indicator_named(name),
                    })
                    .map_err(DatabaseError::Image)?;
                if usize::try_from(id.0).ok() != Some(self.hash_lines.len()) {
                    return Err(DatabaseError::Image(BuildError::TooManySignatures));
                }
                self.hash_lines.push(LinePlace {
                    file,
                    line: outcomes.len(),
                });
                outcomes.push(LineOutcome::Compiled);
            }
        }
        if let Some(unread) = digests.not_read_from {
            self.name_a_catalogue_not_trusted(source, CatalogueNotTrusted::From(unread));
            outcomes.push(LineOutcome::NotTrusted);
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn digests_vouched_for(
        &self,
        contents: &[u8],
        read_before: ReadBefore,
    ) -> Result<CatalogueDigests, CatalogueNotTrusted> {
        let rules = self.certificate_rules.rules();
        let blocking = BlockingRules::among_newest_first(rules.iter().rev().cloned());
        let work = WorkMeter::allowing(self.bounds.steps_per_catalogue);
        let list_signed = |trusted: &[CertificateRule]| {
            list_a_trusted_signer_signed(
                contents,
                CatalogueRules {
                    trusting: &TrustingRules::among_newest_first(trusted.iter().rev().cloned()),
                    blocking: &blocking,
                    moment: SecondsSinceTheEpoch(self.dates.moment.seconds_since_the_epoch),
                    work: &work,
                },
            )
        };
        let (before, behind) = rules.split_at(read_before.certificate_rules.min(rules.len()));
        let trusts = |rule: &CertificateRule| rule.trust == CertificateTrust::Trusted;
        match list_signed(before) {
            Ok(list) => digests_listed_in(list, &work).map_err(CatalogueNotTrusted::Whole),
            Err(_) if behind.iter().any(trusts) && list_signed(rules).is_ok() => {
                Err(CatalogueNotTrusted::RuleNotSurelyReadFirst)
            }
            Err(refused) => Err(CatalogueNotTrusted::Whole(refused)),
        }
    }

    fn trust_nothing_through(&mut self, source: &Source<'_>, because: CatalogueNotTrusted) {
        self.name_a_catalogue_not_trusted(source, because);
        self.record(
            source,
            Some(FileKind::SecurityCatalogue),
            vec![LineOutcome::NotTrusted],
        );
    }

    fn name_a_catalogue_not_trusted(&mut self, source: &Source<'_>, because: CatalogueNotTrusted) {
        self.account
            .catalogues_not_trusted
            .push(NamedCatalogueNotTrusted {
                file: source.file_name(),
                member: source.member_name(),
                because,
            });
    }

    fn load_icons(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let groups = self.icon_groups.get_or_insert_with(IconGroups::default);
            let read = icon_lines::read_line(without_line_ending(line), &self.ignored, groups)
                .map_err(|reason| DatabaseError::MalformedIconLine {
                    file: source.file_name(),
                    member: source.member_name(),
                    line: index.saturating_add(1),
                    reason,
                })?;
            outcomes.push(match read {
                ReadIconLine::Comment => LineOutcome::Comment,
                ReadIconLine::Ignored => LineOutcome::Ignored,
                ReadIconLine::Signature => LineOutcome::Compiled,
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_url_rules(
        &mut self,
        source: &Source<'_>,
        url_file: UrlFile,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        if !self.switches.is_on(PHISHING_ENGINE) {
            let outcome = match url_file {
                UrlFile::Allowed => LineOutcome::NotLoaded,
                UrlFile::Monitored => LineOutcome::SwitchedOff,
            };
            self.record_every_line(source, kind, contents, outcome);
            return Ok(());
        }
        let mut outcomes = Vec::new();
        for (index, line) in lines(contents).enumerate() {
            let read =
                url_lines::read_line(url_file, without_line_ending(line)).map_err(|reason| {
                    DatabaseError::MalformedUrlLine {
                        file: source.file_name(),
                        member: source.member_name(),
                        line: index.saturating_add(1),
                        reason,
                    }
                })?;
            outcomes.push(match read {
                ReadUrlLine::Comment => LineOutcome::Comment,
                ReadUrlLine::OutsideFunctionalityLevel => LineOutcome::OutsideFunctionalityLevel,
                ReadUrlLine::Rule(rule) => {
                    if self.url_rules.add_unless_its_digest_is_allowed(rule) {
                        LineOutcome::Compiled
                    } else {
                        LineOutcome::ShadowedByDuplicate
                    }
                }
            });
        }
        self.record(source, Some(kind), outcomes);
        Ok(())
    }

    fn load_program(
        &mut self,
        source: &Source<'_>,
        kind: FileKind,
        contents: &[u8],
    ) -> Result<(), DatabaseError> {
        if !self.switches.runs_programs() {
            self.record_every_line(source, kind, contents, LineOutcome::SwitchedOff);
            return Ok(());
        }
        let malformed = |reason| DatabaseError::MalformedProgram {
            file: source.file_name(),
            member: source.member_name(),
            reason,
        };
        let parsed = match read_program(contents, source.member.is_some()).map_err(malformed)? {
            ReadProgram::Skipped(skip) => {
                let (outcome, needs) = match skip {
                    ProgramSkip::FunctionalityLevel => {
                        (LineOutcome::OutsideFunctionalityLevel, Vec::new())
                    }
                    ProgramSkip::BeyondThisDebar(beyond) => {
                        let needs = vec![ProgramNeed::BeyondThisDebar(beyond)];
                        self.account_for_a_program_not_in_the_image(source, &needs);
                        (LineOutcome::NotYetCompiled, needs)
                    }
                };
                let lines = lines(contents).map(|_| outcome).collect();
                self.record_needing(source, Some(kind), lines, needs);
                return Ok(());
            }
            ReadProgram::Program(parsed) => parsed,
        };
        if parsed.kind == ProgramKind::Startup {
            if self.startup_program_loaded {
                return Err(malformed(MalformedProgram::SecondStartupProgram));
            }
            self.startup_program_loaded = true;
        }
        let loaded = match parsed.trigger {
            None => self.add_program(source, &parsed, false)?.1,
            Some(trigger) => self.load_program_trigger(source, &parsed, trigger)?,
        };
        let (outcome, needs) = match loaded {
            LoadedProgram::Compiled => (LineOutcome::Compiled, Vec::new()),
            LoadedProgram::Ignored => (LineOutcome::Ignored, Vec::new()),
            LoadedProgram::Needing(needs) => (LineOutcome::NotYetCompiled, needs),
        };
        let lines = lines(contents).map(|_| outcome).collect();
        self.record_needing(source, Some(kind), lines, needs);
        Ok(())
    }

    fn add_program(
        &mut self,
        source: &Source<'_>,
        parsed: &ParsedProgram<'_>,
        triggered: bool,
    ) -> Result<(debar_image::SignatureProgramId, LoadedProgram), DatabaseError> {
        let identifier = source.member.unwrap_or(source.file).to_owned();
        let database_steps = self
            .proof_steps
            .entry(source.file_name())
            .or_insert_with(|| DatabaseProofSteps::for_one_database(self.bounds.program_proofs));
        let proven_inert =
            program_inertness::proven_inert(parsed, self.bounds.program_proofs, database_steps);
        let (body, readiness) = if proven_inert {
            (None, ProgramReadiness::Inert)
        } else {
            match program_lowering::lower(parsed, triggered) {
                Lowering::Runnable(body) => (Some(body), ProgramReadiness::Runnable),
                Lowering::NotYetRunnable(needs) => (None, ProgramReadiness::NotYetRunnable(needs)),
            }
        };
        self.image
            .set_program_rules(program_lowering::program_rules());
        let image_program = self
            .image
            .add_signature_program(SignatureProgram {
                identifier: identifier.clone(),
                kind: parsed.kind,
                from_signed_container: source.signed,
                triggered,
                proven_inert,
                body,
            })
            .map_err(DatabaseError::Image)?;
        let loaded = match &readiness {
            ProgramReadiness::Runnable | ProgramReadiness::Inert => LoadedProgram::Compiled,
            ProgramReadiness::NotYetRunnable(needs) => LoadedProgram::Needing(needs.clone()),
        };
        self.account.programs.push(ProgramAccount {
            container: source.file_name(),
            identifier,
            image_program: Some(image_program),
            readiness,
        });
        Ok((image_program, loaded))
    }

    fn account_for_a_program_not_in_the_image(
        &mut self,
        source: &Source<'_>,
        needs: &[ProgramNeed],
    ) {
        self.account.programs.push(ProgramAccount {
            container: source.file_name(),
            identifier: source.member.unwrap_or(source.file).to_owned(),
            image_program: None,
            readiness: ProgramReadiness::NotYetRunnable(needs.to_vec()),
        });
    }

    fn load_program_trigger(
        &mut self,
        source: &Source<'_>,
        parsed: &ParsedProgram<'_>,
        trigger: &[u8],
    ) -> Result<LoadedProgram, DatabaseError> {
        let read =
            logical_lines::read_program_trigger(trigger, &self.ignored).map_err(|reason| {
                DatabaseError::MalformedProgramTrigger {
                    file: source.file_name(),
                    member: source.member_name(),
                    reason,
                }
            })?;
        let signature = match read {
            ReadLogicalLine::Ignored => return Ok(LoadedProgram::Ignored),
            ReadLogicalLine::NotYetCompiled { .. } => {
                let needs = vec![ProgramNeed::TriggerForm];
                self.account_for_a_program_not_in_the_image(source, &needs);
                return Ok(LoadedProgram::Needing(needs));
            }
            ReadLogicalLine::Comment
            | ReadLogicalLine::NameNotText(_)
            | ReadLogicalLine::OutsideFunctionalityLevel
            | ReadLogicalLine::TargetNotLoaded
            | ReadLogicalLine::NotLoaded => {
                return Err(DatabaseError::ProgramTriggerNotLoaded {
                    file: source.file_name(),
                    member: source.member_name(),
                });
            }
            ReadLogicalLine::Signature(signature) => signature,
        };
        let (program, loaded) = self.add_program(source, parsed, true)?;
        let outcome = if parsed.kind == ProgramKind::Logical {
            LogicalOutcome::RunProgram(program)
        } else {
            LogicalOutcome::HookTriggered(program)
        };
        let name = if source.official {
            signature.name.into_owned()
        } else {
            format!("{}{UNOFFICIAL_SUFFIX}", signature.name)
        };
        self.lengthen(SignatureGroup(signature.target), signature.longest_part);
        self.give_the_normalised_form_a_hash_of_its_own(signature.target, Category::Malware);
        self.image
            .add_logical_signature(&LogicalSignature {
                group: SignatureGroup(signature.target),
                category: Category::Malware,
                name: &name,
                indicator: signature.indicator,
                outcome,
                expression: &signature.expression,
                subsignatures: &signature.subsignatures,
                conditions: &signature.conditions,
            })
            .map_err(DatabaseError::Image)?;
        Ok(loaded)
    }

    fn add_pattern(
        &mut self,
        group: SignatureGroup,
        category: Category,
        placement: Placement,
        pattern: &Pattern,
        plain_bytes: bool,
        outcome: PatternOutcome<'_>,
    ) -> Result<(), DatabaseError> {
        self.image
            .add_pattern_signature(&PatternSignature {
                group,
                category,
                placement,
                report_rank: if plain_bytes {
                    RANK_OF_PLAIN_BYTES
                } else {
                    RANK_OF_OTHER_BODIES
                },
                pattern,
                outcome,
            })
            .map_err(DatabaseError::Image)
    }

    fn recognise_kinds_beyond_the_reference(&mut self) -> Result<(), DatabaseError> {
        for found in &KINDS_FOUND_BEYOND_THE_REFERENCE {
            for mark in found.marks() {
                let pattern = Pattern {
                    before: None,
                    elements: mark.into_iter().map(PatternElement::Byte).collect(),
                    after: None,
                };
                for group in found.groups_searching_for_it() {
                    self.add_pattern(
                        *group,
                        Category::Malware,
                        found.mark_at,
                        &pattern,
                        true,
                        PatternOutcome::TypeFound(TypeFinding {
                            found: found.kind,
                            required: None,
                        }),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn lengthen(&mut self, group: SignatureGroup, longest_part: u32) {
        let longest = self.longest_parts.entry(group).or_insert(0);
        *longest = (*longest).max(longest_part);
    }

    fn note_a_placement(&mut self, target: u32, category: Category, placement: Placement) {
        if matches!(placement, Placement::BeforeEnd { .. }) {
            self.give_the_normalised_form_a_hash_of_its_own(target, category);
        }
    }

    fn give_the_normalised_form_a_hash_of_its_own(&mut self, target: u32, category: Category) {
        if SignatureGroup(target) != TEXT_TARGET_GROUP {
            return;
        }
        self.normalised_text_trusted = match (category, self.normalised_text_trusted) {
            (Category::Malware, _) | (_, NormalisedTextTrusted::ByItsOwnHashToo) => {
                NormalisedTextTrusted::ByItsOwnHashToo
            }
            (
                Category::PotentiallyUnwanted,
                NormalisedTextTrusted::WithItsTextAlone
                | NormalisedTextTrusted::ByItsOwnHashTooWhereUnwantedSignaturesAreMatched,
            ) => NormalisedTextTrusted::ByItsOwnHashTooWhereUnwantedSignaturesAreMatched,
        };
    }

    fn account_every_line(
        &mut self,
        source: &Source<'_>,
        kind: Option<FileKind>,
        contents: &[u8],
        outcome: LineOutcome,
    ) {
        let outcomes = vec![outcome; lines(contents).count()];
        self.record(source, kind, outcomes);
    }

    fn record(&mut self, source: &Source<'_>, kind: Option<FileKind>, lines: Vec<LineOutcome>) {
        self.record_needing(source, kind, lines, Vec::new());
    }

    fn record_needing(
        &mut self,
        source: &Source<'_>,
        kind: Option<FileKind>,
        lines: Vec<LineOutcome>,
        needs: Vec<ProgramNeed>,
    ) {
        self.account.files.push(FileAccount {
            file: source.file.to_owned(),
            member: source.member.map(str::to_owned),
            kind: kind.map_or(NOT_SIGNATURES, kind_description),
            lines,
            signed: source.signed,
            needs,
        });
    }
}

enum LoadedProgram {
    Compiled,
    Ignored,
    Needing(Vec<ProgramNeed>),
}

fn feature_needed_by(signature: &LogicalLine<'_>) -> Option<EngineFeature> {
    let tests_an_expression = signature
        .subsignatures
        .iter()
        .any(|subsignature| matches!(subsignature, Subsignature::RegularExpression(_)));
    if tests_an_expression {
        Some(EngineFeature::RegularExpressionSupport)
    } else if signature.conditions.icon_groups.names_any() {
        Some(EngineFeature::ExecutableIcons)
    } else {
        None
    }
}

fn name_of_a_document(file: &str) -> String {
    file.replace(
        |character| is_space_in_c(character) || CHARACTERS_A_NAME_REPLACES.contains(&character),
        "_",
    )
}

const UNWANTED_PREFIX: &str = "PUA";
const LONGEST_UNWANTED_CATEGORY: usize = 31;

fn unwanted_category_of(name: &str) -> UnwantedCategory<'_> {
    let Some(rest) = name.strip_prefix(UNWANTED_PREFIX) else {
        return UnwantedCategory::Unnamed;
    };
    if !rest.starts_with('.') {
        return UnwantedCategory::Unnamed;
    }
    match rest.rfind('.') {
        Some(last) if last > 0 => rest
            .get(..=last)
            .filter(|category| category.len() <= LONGEST_UNWANTED_CATEGORY)
            .map_or(UnwantedCategory::Unnamed, UnwantedCategory::Named),
        _ => UnwantedCategory::Unnamed,
    }
}

fn member_kind(member: &Member) -> Option<FileKind> {
    let is_index = member
        .name
        .rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("info"));
    if member.name == LICENCE_MEMBER || is_index {
        return None;
    }
    kind_of(&member.name)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_clamav_update_rules::DATABASE_EXTENSIONS;
    use debar_image::{DigestAlgorithm, Image, PartitionKey};

    use super::*;

    const DIGEST: &str = "44d88612fea8a8f36de82e1278abb02f";

    #[test]
    fn the_update_rules_name_every_database_extension_this_part_compiles() {
        let mut compiled: Vec<&str> = FILE_KINDS.iter().map(|(extension, _)| *extension).collect();
        let mut named: Vec<&str> = DATABASE_EXTENSIONS.to_vec();
        compiled.sort_unstable();
        named.sort_unstable();
        assert_eq!(compiled, named);
    }

    const DIGEST_BYTES: [u8; 16] = [
        0x44, 0xd8, 0x86, 0x12, 0xfe, 0xa8, 0xa8, 0xf3, 0x6d, 0xe8, 0x2e, 0x12, 0x78, 0xab, 0xb0,
        0x2f,
    ];

    #[test]
    fn a_hash_of_a_document_in_a_publishers_container_is_named_without_unofficial() {
        let document = format!(
            "<ioc><Indicator><IndicatorItem><Content type='md5'>{DIGEST}</Content></IndicatorItem></Indicator></ioc>"
        );
        for (official, named) in [
            (true, format!("daily.ioc.{DIGEST}")),
            (false, format!("daily.ioc.{DIGEST}.UNOFFICIAL")),
        ] {
            let mut image = ImageBuilder::new();
            let source = Source {
                file: "daily.cvd",
                member: Some("daily.ioc"),
                official,
                signed: official,
            };
            Loader::new(
                &mut image,
                Account::default(),
                CompileBounds::DEFAULT,
                CertificateDatesRule::NO_CERTIFICATE_IS_VALID,
            )
            .load_indicators(&source, FileKind::Indicators, document.as_bytes())
            .unwrap();
            let bytes = image.finish().unwrap();
            let image = Image::open(&bytes).unwrap();
            let hashes = image
                .hash_partition(PartitionKey {
                    purpose: HashPurpose::WholeObjectDetection,
                    category: Category::Malware,
                    algorithm: DigestAlgorithm::Md5,
                })
                .unwrap();
            let name = hashes.lookup_any_size(&DIGEST_BYTES).unwrap().unwrap();
            assert_eq!(image.signature_name(name).unwrap().text, named);
        }
    }
}
