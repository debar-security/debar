use debar_image::SignaturesLeftOut;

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
}

impl LineOutcome {
    pub const ALL: [Self; 10] = [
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
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedBy {
    ASignature,
    APotentiallyUnwantedSignature,
    ASignatureProgram,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAccount {
    pub file: String,
    pub member: Option<String>,
    pub kind: &'static str,
    pub lines: Vec<LineOutcome>,
    pub signed: bool,
    pub matched_by_scans: bool,
    pub detects: Option<DetectedBy>,
}

impl FileAccount {
    #[must_use]
    pub fn signatures_left_out(&self) -> Option<SignaturesLeftOut> {
        let compiled_but_never_matched = if self.matched_by_scans || self.signed {
            0
        } else {
            self.count(LineOutcome::Compiled)
        };
        let lines = self
            .count(LineOutcome::NotYetCompiled)
            .saturating_add(compiled_but_never_matched);
        (lines > 0).then(|| SignaturesLeftOut {
            file: self.file.clone(),
            member: self.member.clone(),
            holds: self.kind.to_owned(),
            lines: u64::try_from(lines).unwrap_or(u64::MAX),
            signed_by_the_publisher: self.signed,
        })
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
}

impl Account {
    #[must_use]
    pub fn signatures_left_out(&self) -> Vec<SignaturesLeftOut> {
        self.files
            .iter()
            .filter_map(FileAccount::signatures_left_out)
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
    pub image_program: debar_image::SignatureProgramId,
    pub readiness: ProgramReadiness,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramReadiness {
    Runnable,
    NotYetRunnable(Vec<ProgramNeed>),
    Inert,
}

pub use crate::program_lowering::ProgramNeed;
