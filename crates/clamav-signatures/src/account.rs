use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use debar_clamav_update_rules::DatabaseAllowedOutOfDate;
use debar_image::{LeftOutBecause, ProgramKind, SignaturesLeftOut, SwitchedOffByALine};

use crate::database_files::NOT_SIGNATURES;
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
}

impl LineOutcome {
    pub const ALL: [Self; 12] = [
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
    pub fn programs_not_obeyed(&self) -> Vec<&ProgramAccount> {
        self.programs
            .iter()
            .filter(|program| program.readiness == ProgramReadiness::NotObeyed)
            .collect()
    }

    #[must_use]
    pub fn files_holding_only_programs_that_never_run(&self) -> BTreeSet<&str> {
        let mut never_run = BTreeMap::new();
        for program in &self.programs {
            *never_run
                .entry((program.container.as_str(), program.identifier.as_str()))
                .or_insert(true) &= matches!(
                program.readiness,
                ProgramReadiness::NeverRuns | ProgramReadiness::NotObeyed
            );
        }
        let mut only = BTreeMap::new();
        for file in self.files.iter().filter(|file| file.kind != NOT_SIGNATURES) {
            let member = file.member.as_deref().unwrap_or(&file.file);
            *only.entry(file.file.as_str()).or_insert(true) &=
                never_run.get(&(file.file.as_str(), member)) == Some(&true);
        }
        only.into_iter()
            .filter_map(|(file, only)| only.then_some(file))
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

impl fmt::Display for ProgramAccount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.identifier)?;
        if self.container == self.identifier {
            Ok(())
        } else {
            write!(formatter, " in {}", self.container)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramReadiness {
    Runnable,
    NotYetRunnable(Vec<ProgramNeed>),
    Inert,
    NeverRuns,
    NotObeyed,
}

impl ProgramReadiness {
    pub(crate) const fn whatever_it_needs(kind: ProgramKind) -> Option<Self> {
        match kind {
            ProgramKind::BeforeClassification => Some(Self::NeverRuns),
            ProgramKind::Startup => Some(Self::NotObeyed),
            ProgramKind::Logical
            | ProgramKind::ExecutableUnpacker
            | ProgramKind::Pdf
            | ProgramKind::EveryExecutable
            | ProgramKind::ElfUnpacker
            | ProgramKind::MachOUnpacker => None,
        }
    }
}

pub use crate::program_lowering::ProgramNeed;
