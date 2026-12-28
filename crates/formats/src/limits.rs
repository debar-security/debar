use debar_matching::WorkMeter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Limit {
    ScanTime,
    LargestFile,
    LargestScan,
    MostFiles,
    DeepestLevel,
    LargestVbaModule,
    MostDecodedScriptBytes,
    LargestNormalisedPage,
    LargestPageWithoutTags,
    LargestNormalisedText,
    MostProducedBytesHeld,
    SpillSpace,
    LargestDecoderHistory,
    LargestDecodedFolder,
    LargestSolidBlocks,
    UndecodedCompression,
    NotBuilt,
    DamagedStructure,
    MissingVolume,
    AlternateDataStream,
    ServiceData,
    Encrypted,
    ExtraSize,
    ExtraFiles,
    AddedScanTime,
    ExtraContentFailed,
    ExtraDepth,
    EncryptedExtraContent,
    SectionHashBytesPerObjectByte,
    LargestHashedSection,
    IconGroupEntries,
    ExecutableImports,
    RtfObjectDataDepth,
    EmailLineFolds,
    EmailHeaderBytes,
    EmailHeaders,
    EmailMimeArguments,
    EmailMimeParts,
    LargestRegularExpressionObject,
    RegularExpressionSteps,
    RegularExpressionChoices,
    RegularExpressionStack,
    WaitingCandidates,
    HeldTypeFinds,
    ResultsMemory,
    TypeFindsLeftOut,
    SignatureTrustMemory,
    RegeneratedReadingMemory,
    ProgramWork,
    ProgramTime,
    ProgramState,
    ProgramBuffers,
    PictureMemory,
    ScriptMemory,
    LargestEmbeddedExecutable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TheWorkSpent {
    IsThatOfExtraContent,
    IsAShareOfTheScans,
}

impl TheWorkSpent {
    #[must_use]
    pub fn told_by(work_of_extra_content: Option<&WorkMeter>) -> Self {
        if work_of_extra_content.is_some_and(WorkMeter::ran_out) {
            Self::IsThatOfExtraContent
        } else {
            Self::IsAShareOfTheScans
        }
    }
}

impl Limit {
    #[must_use]
    pub const fn of_extra_content(self, spent: TheWorkSpent) -> Self {
        match self {
            Self::ScanTime => match spent {
                TheWorkSpent::IsThatOfExtraContent => Self::AddedScanTime,
                TheWorkSpent::IsAShareOfTheScans => Self::ScanTime,
            },
            Self::MostFiles => Self::ExtraFiles,
            Self::MostProducedBytesHeld => Self::ExtraSize,
            Self::DeepestLevel => Self::ExtraDepth,
            limit => limit,
        }
    }

    #[must_use]
    pub const fn bounds_only_extra_content(self) -> bool {
        match self {
            Self::ExtraSize
            | Self::ExtraFiles
            | Self::AddedScanTime
            | Self::ExtraContentFailed
            | Self::ExtraDepth
            | Self::EncryptedExtraContent => true,
            Self::ScanTime
            | Self::LargestFile
            | Self::LargestScan
            | Self::MostFiles
            | Self::DeepestLevel
            | Self::LargestVbaModule
            | Self::MostDecodedScriptBytes
            | Self::LargestNormalisedPage
            | Self::LargestPageWithoutTags
            | Self::LargestNormalisedText
            | Self::MostProducedBytesHeld
            | Self::SpillSpace
            | Self::LargestDecoderHistory
            | Self::LargestDecodedFolder
            | Self::LargestSolidBlocks
            | Self::UndecodedCompression
            | Self::DamagedStructure
            | Self::MissingVolume
            | Self::AlternateDataStream
            | Self::ServiceData
            | Self::Encrypted
            | Self::SectionHashBytesPerObjectByte
            | Self::LargestHashedSection
            | Self::IconGroupEntries
            | Self::ExecutableImports
            | Self::EmailLineFolds
            | Self::EmailHeaderBytes
            | Self::EmailHeaders
            | Self::EmailMimeArguments
            | Self::EmailMimeParts
            | Self::LargestRegularExpressionObject
            | Self::RegularExpressionSteps
            | Self::RegularExpressionChoices
            | Self::RegularExpressionStack
            | Self::HeldTypeFinds
            | Self::ResultsMemory
            | Self::TypeFindsLeftOut
            | Self::WaitingCandidates
            | Self::NotBuilt
            | Self::RtfObjectDataDepth
            | Self::SignatureTrustMemory
            | Self::RegeneratedReadingMemory
            | Self::ProgramWork
            | Self::ProgramTime
            | Self::ProgramState
            | Self::PictureMemory
            | Self::ScriptMemory
            | Self::LargestEmbeddedExecutable
            | Self::ProgramBuffers => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    Alerting(Limit),
    Silently(Limit),
    InTheLinesAt { limit: Limit, place: u64 },
    CuttingShort(Limit),
    BeyondTheReference(Limit),
    ByTheReferenceAlone(Limit),
    DecliningTrust(Limit),
}

impl Reached {
    pub(crate) fn told_of(self, named: Limit, instead: Limit) -> Self {
        let told = |limit| if limit == named { instead } else { limit };
        match self {
            Self::Alerting(limit) => Self::Alerting(told(limit)),
            Self::Silently(limit) => Self::Silently(told(limit)),
            Self::InTheLinesAt { limit, place } => Self::InTheLinesAt {
                limit: told(limit),
                place,
            },
            Self::CuttingShort(limit) => Self::CuttingShort(told(limit)),
            Self::BeyondTheReference(limit) => Self::BeyondTheReference(told(limit)),
            Self::ByTheReferenceAlone(limit) => Self::ByTheReferenceAlone(limit),
            Self::DecliningTrust(limit) => Self::DecliningTrust(limit),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    pub scan_time_spent: bool,
    pub largest_file: Option<u64>,
    pub scan_bytes_left: Option<u64>,
    pub files_left: Option<u64>,
}

impl Room {
    pub fn admit(&self, needed: u64) -> Result<(), Limit> {
        self.admit_a_declared_size(Some(needed))
    }

    pub fn admit_a_declared_size(&self, declared: Option<u64>) -> Result<(), Limit> {
        let exceeds = |limit: Option<u64>| {
            limit.is_some_and(|limit| declared.is_none_or(|declared| declared > limit))
        };
        if self.scan_time_spent {
            return Err(Limit::ScanTime);
        }
        if exceeds(self.scan_bytes_left) {
            return Err(Limit::LargestScan);
        }
        if exceeds(self.largest_file) {
            return Err(Limit::LargestFile);
        }
        if self.files_left == Some(0) {
            return Err(Limit::MostFiles);
        }
        Ok(())
    }

    #[must_use]
    pub fn largest_admitted(&self) -> Option<u64> {
        match (self.largest_file, self.scan_bytes_left) {
            (Some(largest), Some(left)) => Some(largest.min(left)),
            (largest, left) => largest.or(left),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extent {
    Whole,
    Cut { dropped_bytes_end_at: u64 },
}

#[cfg(test)]
mod tests {
    use super::{Limit, Room};

    fn room(largest_file: Option<u64>, scan_bytes_left: Option<u64>) -> Room {
        Room {
            scan_time_spent: false,
            largest_file,
            scan_bytes_left,
            files_left: None,
        }
    }

    #[test]
    fn an_unknown_size_is_refused_by_any_size_limit_however_large() {
        assert_eq!(
            room(Some(u64::MAX), None).admit_a_declared_size(None),
            Err(Limit::LargestFile)
        );
        assert_eq!(
            room(None, Some(u64::MAX)).admit_a_declared_size(None),
            Err(Limit::LargestScan)
        );
        assert_eq!(
            room(Some(u64::MAX), None).admit_a_declared_size(Some(u64::MAX)),
            Ok(())
        );
        assert_eq!(room(None, None).admit_a_declared_size(None), Ok(()));
    }
}
