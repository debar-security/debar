#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EngineFeature {
    ExecutablePariteCheck,
    ExecutableKrizCheck,
    ExecutableMagistrCheck,
    ExecutablePoliposCheck,
    ExecutableSectionHashes,
    UnpackUpx,
    UnpackFsg,
    ExecutableSwizzorCheck,
    UnpackPetite,
    UnpackPespin,
    UnpackYc,
    UnpackWwpack,
    UnpackNspack,
    UnpackMew,
    UnpackUpack,
    UnpackAspack,
    ExecutableCatalogs,
    ExecutableCertificates,
    ExecutableIcons,
    ExecutableImportHashes,
    ElfParsing,
    MachOParsing,
    ArchiveRar,
    ArchiveZip,
    ArchiveGzip,
    ArchiveBzip2,
    ArchiveSzdd,
    ArchiveCab,
    ArchiveChm,
    ArchiveOle2,
    ArchiveTar,
    ArchiveBinhex,
    ArchiveSis,
    ArchiveNsis,
    ArchiveArj,
    ArchiveAutoIt,
    ArchiveCpio,
    ArchiveInstallShield,
    ArchiveSevenZip,
    ArchiveIso9660,
    ArchiveDmg,
    ArchiveXar,
    ArchiveHfsPlus,
    ArchiveXz,
    ArchiveEncrypted,
    ArchiveMbr,
    ArchiveGpt,
    ArchiveApm,
    ArchiveEgg,
    ArchiveUdf,
    ArchiveLha,
    ArchiveAlz,
    DocumentHtml,
    DocumentRtf,
    DocumentPdf,
    DocumentScript,
    DocumentHtmlSkipRaw,
    DocumentJavaScriptNormalisation,
    DocumentSwf,
    DocumentMsXml,
    DocumentOoxml,
    DocumentHwp,
    DocumentOneNote,
    MailMbox,
    MailTnef,
    OtherUuencoded,
    OtherScriptEncoder,
    OtherRiff,
    OtherJpeg,
    OtherCryptFf,
    OtherDataLossPrevention,
    OtherMydoomLog,
    OtherPrefiltering,
    OtherPdfNameObjects,
    OtherPartitionIntersection,
    OtherLzw,
    OtherPng,
    OtherGif,
    OtherTiff,
    OtherImageFuzzyHash,
    PhishingEngine,
    PhishingEntityConversion,
    ProgramInterpreter,
    ProgramCompilerX86,
    ProgramCompilerPpc,
    ProgramCompilerArm,
    StatisticsOff,
    SectionStatisticsOff,
    RegularExpressionSupport,
    RegularExpressionOptions,
    RegularExpressionGlobal,
}

impl EngineFeature {
    pub const OF_WINDOWS_EXECUTABLES: [Self; 20] = [
        Self::ExecutablePariteCheck,
        Self::ExecutableKrizCheck,
        Self::ExecutableMagistrCheck,
        Self::ExecutablePoliposCheck,
        Self::ExecutableSectionHashes,
        Self::UnpackUpx,
        Self::UnpackFsg,
        Self::ExecutableSwizzorCheck,
        Self::UnpackPetite,
        Self::UnpackPespin,
        Self::UnpackYc,
        Self::UnpackWwpack,
        Self::UnpackNspack,
        Self::UnpackMew,
        Self::UnpackUpack,
        Self::UnpackAspack,
        Self::ExecutableCatalogs,
        Self::ExecutableCertificates,
        Self::ExecutableIcons,
        Self::ExecutableImportHashes,
    ];

    pub const ALL: [Self; 91] = [
        Self::ExecutablePariteCheck,
        Self::ExecutableKrizCheck,
        Self::ExecutableMagistrCheck,
        Self::ExecutablePoliposCheck,
        Self::ExecutableSectionHashes,
        Self::UnpackUpx,
        Self::UnpackFsg,
        Self::ExecutableSwizzorCheck,
        Self::UnpackPetite,
        Self::UnpackPespin,
        Self::UnpackYc,
        Self::UnpackWwpack,
        Self::UnpackNspack,
        Self::UnpackMew,
        Self::UnpackUpack,
        Self::UnpackAspack,
        Self::ExecutableCatalogs,
        Self::ExecutableCertificates,
        Self::ExecutableIcons,
        Self::ExecutableImportHashes,
        Self::ElfParsing,
        Self::MachOParsing,
        Self::ArchiveRar,
        Self::ArchiveZip,
        Self::ArchiveGzip,
        Self::ArchiveBzip2,
        Self::ArchiveSzdd,
        Self::ArchiveCab,
        Self::ArchiveChm,
        Self::ArchiveOle2,
        Self::ArchiveTar,
        Self::ArchiveBinhex,
        Self::ArchiveSis,
        Self::ArchiveNsis,
        Self::ArchiveArj,
        Self::ArchiveAutoIt,
        Self::ArchiveCpio,
        Self::ArchiveInstallShield,
        Self::ArchiveSevenZip,
        Self::ArchiveIso9660,
        Self::ArchiveDmg,
        Self::ArchiveXar,
        Self::ArchiveHfsPlus,
        Self::ArchiveXz,
        Self::ArchiveEncrypted,
        Self::ArchiveMbr,
        Self::ArchiveGpt,
        Self::ArchiveApm,
        Self::ArchiveEgg,
        Self::ArchiveUdf,
        Self::ArchiveLha,
        Self::ArchiveAlz,
        Self::DocumentHtml,
        Self::DocumentRtf,
        Self::DocumentPdf,
        Self::DocumentScript,
        Self::DocumentHtmlSkipRaw,
        Self::DocumentJavaScriptNormalisation,
        Self::DocumentSwf,
        Self::DocumentMsXml,
        Self::DocumentOoxml,
        Self::DocumentHwp,
        Self::DocumentOneNote,
        Self::MailMbox,
        Self::MailTnef,
        Self::OtherUuencoded,
        Self::OtherScriptEncoder,
        Self::OtherRiff,
        Self::OtherJpeg,
        Self::OtherCryptFf,
        Self::OtherDataLossPrevention,
        Self::OtherMydoomLog,
        Self::OtherPrefiltering,
        Self::OtherPdfNameObjects,
        Self::OtherPartitionIntersection,
        Self::OtherLzw,
        Self::OtherPng,
        Self::OtherGif,
        Self::OtherTiff,
        Self::OtherImageFuzzyHash,
        Self::PhishingEngine,
        Self::PhishingEntityConversion,
        Self::ProgramInterpreter,
        Self::ProgramCompilerX86,
        Self::ProgramCompilerPpc,
        Self::ProgramCompilerArm,
        Self::StatisticsOff,
        Self::SectionStatisticsOff,
        Self::RegularExpressionSupport,
        Self::RegularExpressionOptions,
        Self::RegularExpressionGlobal,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExecutablePariteCheck => "executable-parite-check",
            Self::ExecutableKrizCheck => "executable-kriz-check",
            Self::ExecutableMagistrCheck => "executable-magistr-check",
            Self::ExecutablePoliposCheck => "executable-polipos-check",
            Self::ExecutableSectionHashes => "executable-section-hashes",
            Self::UnpackUpx => "unpack-upx",
            Self::UnpackFsg => "unpack-fsg",
            Self::ExecutableSwizzorCheck => "executable-swizzor-check",
            Self::UnpackPetite => "unpack-petite",
            Self::UnpackPespin => "unpack-pespin",
            Self::UnpackYc => "unpack-yc",
            Self::UnpackWwpack => "unpack-wwpack",
            Self::UnpackNspack => "unpack-nspack",
            Self::UnpackMew => "unpack-mew",
            Self::UnpackUpack => "unpack-upack",
            Self::UnpackAspack => "unpack-aspack",
            Self::ExecutableCatalogs => "executable-catalogs",
            Self::ExecutableCertificates => "executable-certificates",
            Self::ExecutableIcons => "executable-icons",
            Self::ExecutableImportHashes => "executable-import-hashes",
            Self::ElfParsing => "elf-parsing",
            Self::MachOParsing => "mach-o-parsing",
            Self::ArchiveRar => "archive-rar",
            Self::ArchiveZip => "archive-zip",
            Self::ArchiveGzip => "archive-gzip",
            Self::ArchiveBzip2 => "archive-bzip2",
            Self::ArchiveSzdd => "archive-szdd",
            Self::ArchiveCab => "archive-cab",
            Self::ArchiveChm => "archive-chm",
            Self::ArchiveOle2 => "archive-ole2",
            Self::ArchiveTar => "archive-tar",
            Self::ArchiveBinhex => "archive-binhex",
            Self::ArchiveSis => "archive-sis",
            Self::ArchiveNsis => "archive-nsis",
            Self::ArchiveArj => "archive-arj",
            Self::ArchiveAutoIt => "archive-autoit",
            Self::ArchiveCpio => "archive-cpio",
            Self::ArchiveInstallShield => "archive-installshield",
            Self::ArchiveSevenZip => "archive-seven-zip",
            Self::ArchiveIso9660 => "archive-iso-9660",
            Self::ArchiveDmg => "archive-dmg",
            Self::ArchiveXar => "archive-xar",
            Self::ArchiveHfsPlus => "archive-hfs-plus",
            Self::ArchiveXz => "archive-xz",
            Self::ArchiveEncrypted => "archive-encrypted",
            Self::ArchiveMbr => "archive-mbr",
            Self::ArchiveGpt => "archive-gpt",
            Self::ArchiveApm => "archive-apm",
            Self::ArchiveEgg => "archive-egg",
            Self::ArchiveUdf => "archive-udf",
            Self::ArchiveLha => "archive-lha",
            Self::ArchiveAlz => "archive-alz",
            Self::DocumentHtml => "document-html",
            Self::DocumentRtf => "document-rtf",
            Self::DocumentPdf => "document-pdf",
            Self::DocumentScript => "document-script",
            Self::DocumentHtmlSkipRaw => "document-html-skip-raw",
            Self::DocumentJavaScriptNormalisation => "document-javascript-normalisation",
            Self::DocumentSwf => "document-swf",
            Self::DocumentMsXml => "document-msxml",
            Self::DocumentOoxml => "document-ooxml",
            Self::DocumentHwp => "document-hwp",
            Self::DocumentOneNote => "document-onenote",
            Self::MailMbox => "mail-mbox",
            Self::MailTnef => "mail-tnef",
            Self::OtherUuencoded => "other-uuencoded",
            Self::OtherScriptEncoder => "other-script-encoder",
            Self::OtherRiff => "other-riff",
            Self::OtherJpeg => "other-jpeg",
            Self::OtherCryptFf => "other-cryptff",
            Self::OtherDataLossPrevention => "other-data-loss-prevention",
            Self::OtherMydoomLog => "other-mydoom-log",
            Self::OtherPrefiltering => "other-prefiltering",
            Self::OtherPdfNameObjects => "other-pdf-name-objects",
            Self::OtherPartitionIntersection => "other-partition-intersection",
            Self::OtherLzw => "other-lzw",
            Self::OtherPng => "other-png",
            Self::OtherGif => "other-gif",
            Self::OtherTiff => "other-tiff",
            Self::OtherImageFuzzyHash => "other-image-fuzzy-hash",
            Self::PhishingEngine => "phishing-engine",
            Self::PhishingEntityConversion => "phishing-entity-conversion",
            Self::ProgramInterpreter => "program-interpreter",
            Self::ProgramCompilerX86 => "program-compiler-x86",
            Self::ProgramCompilerPpc => "program-compiler-ppc",
            Self::ProgramCompilerArm => "program-compiler-arm",
            Self::StatisticsOff => "statistics-off",
            Self::SectionStatisticsOff => "section-statistics-off",
            Self::RegularExpressionSupport => "regular-expression-support",
            Self::RegularExpressionOptions => "regular-expression-options",
            Self::RegularExpressionGlobal => "regular-expression-global",
        }
    }

    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::ExecutablePariteCheck => 0,
            Self::ExecutableKrizCheck => 1,
            Self::ExecutableMagistrCheck => 2,
            Self::ExecutablePoliposCheck => 3,
            Self::ExecutableSectionHashes => 4,
            Self::UnpackUpx => 5,
            Self::UnpackFsg => 6,
            Self::ExecutableSwizzorCheck => 7,
            Self::UnpackPetite => 8,
            Self::UnpackPespin => 9,
            Self::UnpackYc => 10,
            Self::UnpackWwpack => 11,
            Self::UnpackNspack => 12,
            Self::UnpackMew => 13,
            Self::UnpackUpack => 14,
            Self::UnpackAspack => 15,
            Self::ExecutableCatalogs => 16,
            Self::ExecutableCertificates => 17,
            Self::ExecutableIcons => 18,
            Self::ExecutableImportHashes => 19,
            Self::ElfParsing => 20,
            Self::MachOParsing => 21,
            Self::ArchiveRar => 22,
            Self::ArchiveZip => 23,
            Self::ArchiveGzip => 24,
            Self::ArchiveBzip2 => 25,
            Self::ArchiveSzdd => 26,
            Self::ArchiveCab => 27,
            Self::ArchiveChm => 28,
            Self::ArchiveOle2 => 29,
            Self::ArchiveTar => 30,
            Self::ArchiveBinhex => 31,
            Self::ArchiveSis => 32,
            Self::ArchiveNsis => 33,
            Self::ArchiveArj => 34,
            Self::ArchiveAutoIt => 35,
            Self::ArchiveCpio => 36,
            Self::ArchiveInstallShield => 37,
            Self::ArchiveSevenZip => 38,
            Self::ArchiveIso9660 => 39,
            Self::ArchiveDmg => 40,
            Self::ArchiveXar => 41,
            Self::ArchiveHfsPlus => 42,
            Self::ArchiveXz => 43,
            Self::ArchiveEncrypted => 44,
            Self::ArchiveMbr => 45,
            Self::ArchiveGpt => 46,
            Self::ArchiveApm => 47,
            Self::ArchiveEgg => 48,
            Self::ArchiveUdf => 49,
            Self::ArchiveLha => 50,
            Self::ArchiveAlz => 51,
            Self::DocumentHtml => 52,
            Self::DocumentRtf => 53,
            Self::DocumentPdf => 54,
            Self::DocumentScript => 55,
            Self::DocumentHtmlSkipRaw => 56,
            Self::DocumentJavaScriptNormalisation => 57,
            Self::DocumentSwf => 58,
            Self::DocumentMsXml => 59,
            Self::DocumentOoxml => 60,
            Self::DocumentHwp => 61,
            Self::DocumentOneNote => 62,
            Self::MailMbox => 63,
            Self::MailTnef => 64,
            Self::OtherUuencoded => 65,
            Self::OtherScriptEncoder => 66,
            Self::OtherRiff => 67,
            Self::OtherJpeg => 68,
            Self::OtherCryptFf => 69,
            Self::OtherDataLossPrevention => 70,
            Self::OtherMydoomLog => 71,
            Self::OtherPrefiltering => 72,
            Self::OtherPdfNameObjects => 73,
            Self::OtherPartitionIntersection => 74,
            Self::OtherLzw => 75,
            Self::OtherPng => 76,
            Self::OtherGif => 77,
            Self::OtherTiff => 78,
            Self::OtherImageFuzzyHash => 79,
            Self::PhishingEngine => 80,
            Self::PhishingEntityConversion => 81,
            Self::ProgramInterpreter => 82,
            Self::ProgramCompilerX86 => 83,
            Self::ProgramCompilerPpc => 84,
            Self::ProgramCompilerArm => 85,
            Self::StatisticsOff => 86,
            Self::SectionStatisticsOff => 87,
            Self::RegularExpressionSupport => 88,
            Self::RegularExpressionOptions => 89,
            Self::RegularExpressionGlobal => 90,
        }
    }

    #[must_use]
    pub fn of_code(code: u16) -> Option<Self> {
        Self::ALL.get(usize::from(code)).copied()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineFeaturesMalformed;

pub fn build(enabled: &[EngineFeature]) -> Vec<u8> {
    let mut codes: Vec<u16> = enabled.iter().map(|feature| feature.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    codes.iter().flat_map(|code| code.to_le_bytes()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineFeatures {
    switched_on: u128,
}

const _: () = assert!(EngineFeature::ALL.len() <= 128);

impl EngineFeatures {
    pub fn read(bytes: &[u8]) -> Result<Self, EngineFeaturesMalformed> {
        let (codes, rest) = bytes.as_chunks::<2>();
        if !rest.is_empty() {
            return Err(EngineFeaturesMalformed);
        }
        let mut switched_on = 0;
        for code in codes {
            let feature =
                EngineFeature::of_code(u16::from_le_bytes(*code)).ok_or(EngineFeaturesMalformed)?;
            switched_on |= Self::bit(feature);
        }
        Ok(Self { switched_on })
    }

    pub fn enabled(self) -> impl Iterator<Item = EngineFeature> {
        EngineFeature::ALL
            .into_iter()
            .filter(move |feature| self.contains(*feature))
    }

    #[must_use]
    pub const fn contains(self, feature: EngineFeature) -> bool {
        self.switched_on & Self::bit(feature) != 0
    }

    const fn bit(feature: EngineFeature) -> u128 {
        1 << feature.code()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_feature_has_the_code_of_its_place_among_them_all() {
        for (code, feature) in (0..).zip(EngineFeature::ALL) {
            assert_eq!(feature.code(), code);
            assert_eq!(EngineFeature::of_code(code), Some(feature));
        }
    }

    #[test]
    fn a_code_no_feature_has_and_half_a_code_are_refused() {
        let known = EngineFeature::ArchiveZip.code().to_le_bytes();
        assert!(EngineFeatures::read(&known).is_ok());
        let unknown = u16::MAX.to_le_bytes();
        for damaged in [[known, unknown].concat(), known[..1].to_vec()] {
            assert_eq!(EngineFeatures::read(&damaged), Err(EngineFeaturesMalformed));
        }
    }
}
