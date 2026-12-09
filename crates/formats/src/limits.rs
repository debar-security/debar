#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    ScanTime,
    LargestFile,
    LargestScan,
    MostFiles,
    DeepestLevel,
    LargestVbaModule,
    MostDecodedScriptBytes,
    MostProducedBytesHeld,
    SpillSpace,
    LargestDecoderHistory,
    LargestDecodedFolder,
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
    RegularExpressionInstructionsPerStep,
    WaitingCandidates,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reached {
    Alerting(Limit),
    Silently(Limit),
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
        if self.scan_time_spent {
            return Err(Limit::ScanTime);
        }
        if self.scan_bytes_left.is_some_and(|left| needed > left) {
            return Err(Limit::LargestScan);
        }
        if self.largest_file.is_some_and(|largest| needed > largest) {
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
