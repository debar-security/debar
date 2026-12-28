use std::fmt;

use debar_certificates::{CatalogueRefused, UnreadMember};
use debar_clamav_update_rules::DatabaseAllowedOutOfDate;
use debar_image::{LeftOutBecause, SignaturesLeftOut, SwitchedOffByALine};

use crate::indicator_documents::DocumentDamage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LineOutcome {
    Compiled,
    OutsideFunctionalityLevel,
    Ignored,
    Comment,
    NotASignature,
    TargetNotLoaded,
    NotLoaded,
    NeverReports,
    ShadowedByDuplicate,
    NotYetCompiled,
    SwitchedOff,
    PastDamage,
    NotTrusted,
}

impl LineOutcome {
    pub const ALL: [Self; 13] = [
        Self::Compiled,
        Self::OutsideFunctionalityLevel,
        Self::Ignored,
        Self::Comment,
        Self::NotASignature,
        Self::TargetNotLoaded,
        Self::NotLoaded,
        Self::NeverReports,
        Self::ShadowedByDuplicate,
        Self::NotYetCompiled,
        Self::SwitchedOff,
        Self::PastDamage,
        Self::NotTrusted,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAccount {
    pub file: String,
    pub member: Option<String>,
    pub kind: &'static str,
    pub lines: Vec<LineOutcome>,
    pub signed: bool,
    pub needs: Vec<ProgramNeed>,
}

impl FileAccount {
    #[must_use]
    pub fn signatures_left_out(&self) -> Vec<SignaturesLeftOut> {
        [
            (
                LeftOutBecause::NotSupported,
                self.count(LineOutcome::NotYetCompiled),
            ),
            (
                LeftOutBecause::SwitchedOff,
                self.count(LineOutcome::SwitchedOff),
            ),
            (LeftOutBecause::Damaged, self.count(LineOutcome::PastDamage)),
        ]
        .into_iter()
        .filter(|(_, lines)| *lines > 0)
        .map(|(because, lines)| SignaturesLeftOut {
            file: self.file.clone(),
            member: self.member.clone(),
            holds: self.kind.to_owned(),
            needs: match because {
                LeftOutBecause::NotSupported => {
                    self.needs.iter().map(ProgramNeed::to_string).collect()
                }
                LeftOutBecause::SwitchedOff | LeftOutBecause::Damaged => Vec::new(),
            },
            lines: u64::try_from(lines).unwrap_or(u64::MAX),
            signed_by_the_publisher: self.signed,
            because,
        })
        .collect()
    }

    #[must_use]
    pub fn count(&self, outcome: LineOutcome) -> usize {
        self.lines.iter().filter(|line| **line == outcome).count()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub files: Vec<FileAccount>,
    pub not_databases: Vec<String>,
    pub default_file_types: Vec<LineOutcome>,
    pub programs: Vec<ProgramAccount>,
    pub switched_off: Vec<SwitchedOffByALine>,
    pub allowed_out_of_date: Vec<DatabaseAllowedOutOfDate>,
    pub damaged: Vec<DamagedDocument>,
    pub without_a_hash: Vec<String>,
    pub catalogues_not_trusted: Vec<NamedCatalogueNotTrusted>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedCatalogueNotTrusted {
    pub file: String,
    pub member: Option<String>,
    pub because: CatalogueNotTrusted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueNotTrusted {
    Whole(CatalogueRefused),
    InsideAContainer,
    RuleNotSurelyReadFirst,
    From(UnreadMember),
}

impl fmt::Display for CatalogueNotTrusted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Whole(refused) => write!(formatter, "trusts nothing: {refused}"),
            Self::InsideAContainer => formatter
                .write_str("trusts nothing: a security catalogue inside a container is not read"),
            Self::RuleNotSurelyReadFirst => formatter.write_str(
                "trusts nothing: the certificate rule that trusts its signer stands in a container; put that rule into a .crb file of the folder itself",
            ),
            Self::From(unread) => {
                write!(formatter, "trusts only what it lists before {unread}")
            }
        }
    }
}

impl fmt::Display for NamedCatalogueNotTrusted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(member) = &self.member {
            write!(formatter, "{member} in ")?;
        }
        write!(formatter, "{} {}", self.file, self.because)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedDocument {
    pub file: String,
    pub member: Option<String>,
    pub line: usize,
    pub damage: DocumentDamage,
}

impl fmt::Display for DamagedDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.file)?;
        if let Some(member) = &self.member {
            write!(formatter, ", member {member}")?;
        }
        write!(
            formatter,
            " line {}: {}; what follows is not read",
            self.line, self.damage
        )
    }
}

impl Account {
    #[must_use]
    pub fn signatures_left_out(&self) -> Vec<SignaturesLeftOut> {
        self.files
            .iter()
            .flat_map(FileAccount::signatures_left_out)
            .collect()
    }

    #[must_use]
    pub fn uses_the_default_file_types(&self) -> bool {
        !self.default_file_types.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramAccount {
    pub container: String,
    pub identifier: String,
    pub image_program: Option<debar_image::SignatureProgramId>,
    pub readiness: ProgramReadiness,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramReadiness {
    Runnable,
    NotYetRunnable(Vec<ProgramNeed>),
    Inert,
}

pub use crate::program_lowering::ProgramNeed;
