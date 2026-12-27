use std::fmt;

use crate::numbers::{leading_number, outside_the_functionality_level, scanned_hexadecimal};
use debar_image::{EngineFeature, WhenSwitchedOff};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SwitchModule {
    Executable,
    Elf,
    MachO,
    Archive,
    Document,
    Mail,
    Other,
    Phishing,
    Programs,
    Statistics,
    RegularExpressions,
}

const MODULES: [(&[u8], SwitchModule, u32); 11] = [
    (b"PE:", SwitchModule::Executable, 0x000F_FF7F),
    (b"ELF:", SwitchModule::Elf, 0x1),
    (b"MACHO:", SwitchModule::MachO, 0x1),
    (b"ARCHIVE:", SwitchModule::Archive, 0x3FFF_FFFF),
    (b"DOCUMENT:", SwitchModule::Document, 0x7FF),
    (b"MAIL:", SwitchModule::Mail, 0x3),
    (b"OTHER:", SwitchModule::Other, 0x7FBF),
    (b"PHISHING:", SwitchModule::Phishing, 0x3),
    (b"BYTECODE:", SwitchModule::Programs, 0x7),
    (b"STATS:", SwitchModule::Statistics, 0x0),
    (b"PCRE:", SwitchModule::RegularExpressions, 0x7),
];

pub const CATALOGUES: (SwitchModule, u32) = (SwitchModule::Executable, 0x1_0000);
pub const CERTIFICATES: (SwitchModule, u32) = (SwitchModule::Executable, 0x2_0000);
pub const PHISHING_ENGINE: (SwitchModule, u32) = (SwitchModule::Phishing, 0x1);
const PROGRAM_ENGINES: u32 = 0xF;

const FEATURES: [(SwitchModule, u32, EngineFeature); 91] = [
    (
        SwitchModule::Executable,
        0x1,
        EngineFeature::ExecutablePariteCheck,
    ),
    (
        SwitchModule::Executable,
        0x2,
        EngineFeature::ExecutableKrizCheck,
    ),
    (
        SwitchModule::Executable,
        0x4,
        EngineFeature::ExecutableMagistrCheck,
    ),
    (
        SwitchModule::Executable,
        0x8,
        EngineFeature::ExecutablePoliposCheck,
    ),
    (
        SwitchModule::Executable,
        0x10,
        EngineFeature::ExecutableSectionHashes,
    ),
    (SwitchModule::Executable, 0x20, EngineFeature::UnpackUpx),
    (SwitchModule::Executable, 0x40, EngineFeature::UnpackFsg),
    (
        SwitchModule::Executable,
        0x80,
        EngineFeature::ExecutableSwizzorCheck,
    ),
    (SwitchModule::Executable, 0x100, EngineFeature::UnpackPetite),
    (SwitchModule::Executable, 0x200, EngineFeature::UnpackPespin),
    (SwitchModule::Executable, 0x400, EngineFeature::UnpackYc),
    (SwitchModule::Executable, 0x800, EngineFeature::UnpackWwpack),
    (
        SwitchModule::Executable,
        0x1000,
        EngineFeature::UnpackNspack,
    ),
    (SwitchModule::Executable, 0x2000, EngineFeature::UnpackMew),
    (SwitchModule::Executable, 0x4000, EngineFeature::UnpackUpack),
    (
        SwitchModule::Executable,
        0x8000,
        EngineFeature::UnpackAspack,
    ),
    (
        SwitchModule::Executable,
        0x1_0000,
        EngineFeature::ExecutableCatalogs,
    ),
    (
        SwitchModule::Executable,
        0x2_0000,
        EngineFeature::ExecutableCertificates,
    ),
    (
        SwitchModule::Executable,
        0x4_0000,
        EngineFeature::ExecutableIcons,
    ),
    (
        SwitchModule::Executable,
        0x8_0000,
        EngineFeature::ExecutableImportHashes,
    ),
    (SwitchModule::Elf, 0x1, EngineFeature::ElfParsing),
    (SwitchModule::MachO, 0x1, EngineFeature::MachOParsing),
    (SwitchModule::Archive, 0x1, EngineFeature::ArchiveRar),
    (SwitchModule::Archive, 0x2, EngineFeature::ArchiveZip),
    (SwitchModule::Archive, 0x4, EngineFeature::ArchiveGzip),
    (SwitchModule::Archive, 0x8, EngineFeature::ArchiveBzip2),
    (SwitchModule::Archive, 0x10, EngineFeature::ArchiveSzdd),
    (SwitchModule::Archive, 0x20, EngineFeature::ArchiveCab),
    (SwitchModule::Archive, 0x40, EngineFeature::ArchiveChm),
    (SwitchModule::Archive, 0x80, EngineFeature::ArchiveOle2),
    (SwitchModule::Archive, 0x100, EngineFeature::ArchiveTar),
    (SwitchModule::Archive, 0x200, EngineFeature::ArchiveBinhex),
    (SwitchModule::Archive, 0x400, EngineFeature::ArchiveSis),
    (SwitchModule::Archive, 0x800, EngineFeature::ArchiveNsis),
    (SwitchModule::Archive, 0x1000, EngineFeature::ArchiveArj),
    (SwitchModule::Archive, 0x2000, EngineFeature::ArchiveAutoIt),
    (SwitchModule::Archive, 0x4000, EngineFeature::ArchiveCpio),
    (
        SwitchModule::Archive,
        0x8000,
        EngineFeature::ArchiveInstallShield,
    ),
    (
        SwitchModule::Archive,
        0x1_0000,
        EngineFeature::ArchiveSevenZip,
    ),
    (
        SwitchModule::Archive,
        0x2_0000,
        EngineFeature::ArchiveIso9660,
    ),
    (SwitchModule::Archive, 0x4_0000, EngineFeature::ArchiveDmg),
    (SwitchModule::Archive, 0x8_0000, EngineFeature::ArchiveXar),
    (
        SwitchModule::Archive,
        0x10_0000,
        EngineFeature::ArchiveHfsPlus,
    ),
    (SwitchModule::Archive, 0x20_0000, EngineFeature::ArchiveXz),
    (
        SwitchModule::Archive,
        0x40_0000,
        EngineFeature::ArchiveEncrypted,
    ),
    (SwitchModule::Archive, 0x80_0000, EngineFeature::ArchiveMbr),
    (SwitchModule::Archive, 0x100_0000, EngineFeature::ArchiveGpt),
    (SwitchModule::Archive, 0x200_0000, EngineFeature::ArchiveApm),
    (SwitchModule::Archive, 0x400_0000, EngineFeature::ArchiveEgg),
    (SwitchModule::Archive, 0x800_0000, EngineFeature::ArchiveUdf),
    (
        SwitchModule::Archive,
        0x1000_0000,
        EngineFeature::ArchiveLha,
    ),
    (
        SwitchModule::Archive,
        0x2000_0000,
        EngineFeature::ArchiveAlz,
    ),
    (SwitchModule::Document, 0x1, EngineFeature::DocumentHtml),
    (SwitchModule::Document, 0x2, EngineFeature::DocumentRtf),
    (SwitchModule::Document, 0x4, EngineFeature::DocumentPdf),
    (SwitchModule::Document, 0x8, EngineFeature::DocumentScript),
    (
        SwitchModule::Document,
        0x10,
        EngineFeature::DocumentHtmlSkipRaw,
    ),
    (
        SwitchModule::Document,
        0x20,
        EngineFeature::DocumentJavaScriptNormalisation,
    ),
    (SwitchModule::Document, 0x40, EngineFeature::DocumentSwf),
    (SwitchModule::Document, 0x80, EngineFeature::DocumentMsXml),
    (SwitchModule::Document, 0x100, EngineFeature::DocumentOoxml),
    (SwitchModule::Document, 0x200, EngineFeature::DocumentHwp),
    (
        SwitchModule::Document,
        0x400,
        EngineFeature::DocumentOneNote,
    ),
    (SwitchModule::Mail, 0x1, EngineFeature::MailMbox),
    (SwitchModule::Mail, 0x2, EngineFeature::MailTnef),
    (SwitchModule::Other, 0x1, EngineFeature::OtherUuencoded),
    (SwitchModule::Other, 0x2, EngineFeature::OtherScriptEncoder),
    (SwitchModule::Other, 0x4, EngineFeature::OtherRiff),
    (SwitchModule::Other, 0x8, EngineFeature::OtherJpeg),
    (SwitchModule::Other, 0x10, EngineFeature::OtherCryptFf),
    (
        SwitchModule::Other,
        0x20,
        EngineFeature::OtherDataLossPrevention,
    ),
    (SwitchModule::Other, 0x40, EngineFeature::OtherMydoomLog),
    (SwitchModule::Other, 0x80, EngineFeature::OtherPrefiltering),
    (
        SwitchModule::Other,
        0x100,
        EngineFeature::OtherPdfNameObjects,
    ),
    (
        SwitchModule::Other,
        0x200,
        EngineFeature::OtherPartitionIntersection,
    ),
    (SwitchModule::Other, 0x400, EngineFeature::OtherLzw),
    (SwitchModule::Other, 0x800, EngineFeature::OtherPng),
    (SwitchModule::Other, 0x1000, EngineFeature::OtherGif),
    (SwitchModule::Other, 0x2000, EngineFeature::OtherTiff),
    (
        SwitchModule::Other,
        0x4000,
        EngineFeature::OtherImageFuzzyHash,
    ),
    (SwitchModule::Phishing, 0x1, EngineFeature::PhishingEngine),
    (
        SwitchModule::Phishing,
        0x2,
        EngineFeature::PhishingEntityConversion,
    ),
    (
        SwitchModule::Programs,
        0x1,
        EngineFeature::ProgramInterpreter,
    ),
    (
        SwitchModule::Programs,
        0x2,
        EngineFeature::ProgramCompilerX86,
    ),
    (
        SwitchModule::Programs,
        0x4,
        EngineFeature::ProgramCompilerPpc,
    ),
    (
        SwitchModule::Programs,
        0x8,
        EngineFeature::ProgramCompilerArm,
    ),
    (SwitchModule::Statistics, 0x1, EngineFeature::StatisticsOff),
    (
        SwitchModule::Statistics,
        0x2,
        EngineFeature::SectionStatisticsOff,
    ),
    (
        SwitchModule::RegularExpressions,
        0x1,
        EngineFeature::RegularExpressionSupport,
    ),
    (
        SwitchModule::RegularExpressions,
        0x2,
        EngineFeature::RegularExpressionOptions,
    ),
    (
        SwitchModule::RegularExpressions,
        0x4,
        EngineFeature::RegularExpressionGlobal,
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ThingSwitched {
    ByDebar(WhenSwitchedOff),
    DebarLacks,
    ChangesNoDetection,
}

const fn thing_switched(feature: EngineFeature) -> ThingSwitched {
    match feature {
        EngineFeature::ExecutablePariteCheck
        | EngineFeature::ExecutableKrizCheck
        | EngineFeature::ExecutableMagistrCheck
        | EngineFeature::ExecutablePoliposCheck
        | EngineFeature::ExecutableSectionHashes
        | EngineFeature::ExecutableImportHashes
        | EngineFeature::UnpackUpx
        | EngineFeature::UnpackFsg
        | EngineFeature::UnpackPetite
        | EngineFeature::UnpackPespin
        | EngineFeature::UnpackYc
        | EngineFeature::UnpackWwpack
        | EngineFeature::UnpackNspack
        | EngineFeature::UnpackMew
        | EngineFeature::UnpackUpack
        | EngineFeature::UnpackAspack
        | EngineFeature::ExecutableCatalogs
        | EngineFeature::ExecutableCertificates
        | EngineFeature::ExecutableIcons
        | EngineFeature::MachOParsing
        | EngineFeature::ArchiveRar
        | EngineFeature::ArchiveZip
        | EngineFeature::ArchiveGzip
        | EngineFeature::ArchiveBzip2
        | EngineFeature::ArchiveSzdd
        | EngineFeature::ArchiveBinhex
        | EngineFeature::ArchiveSis
        | EngineFeature::ArchiveCab
        | EngineFeature::ArchiveOle2
        | EngineFeature::ArchiveTar
        | EngineFeature::ArchiveAutoIt
        | EngineFeature::ArchiveCpio
        | EngineFeature::ArchiveInstallShield
        | EngineFeature::ArchiveSevenZip
        | EngineFeature::ArchiveXz
        | EngineFeature::ArchiveLha
        | EngineFeature::ArchiveEgg
        | EngineFeature::ArchiveAlz
        | EngineFeature::ArchiveArj
        | EngineFeature::ArchiveDmg
        | EngineFeature::DocumentHtml
        | EngineFeature::DocumentRtf
        | EngineFeature::DocumentPdf
        | EngineFeature::DocumentScript
        | EngineFeature::DocumentJavaScriptNormalisation
        | EngineFeature::DocumentSwf
        | EngineFeature::DocumentHwp
        | EngineFeature::MailMbox
        | EngineFeature::MailTnef
        | EngineFeature::OtherRiff
        | EngineFeature::OtherJpeg
        | EngineFeature::OtherPdfNameObjects
        | EngineFeature::OtherLzw
        | EngineFeature::OtherPng
        | EngineFeature::OtherGif
        | EngineFeature::OtherTiff
        | EngineFeature::OtherImageFuzzyHash
        | EngineFeature::PhishingEngine
        | EngineFeature::ProgramInterpreter
        | EngineFeature::RegularExpressionSupport => {
            ThingSwitched::ByDebar(WhenSwitchedOff::ScansLess)
        }
        EngineFeature::DocumentHtmlSkipRaw
        | EngineFeature::PhishingEntityConversion
        | EngineFeature::RegularExpressionOptions
        | EngineFeature::RegularExpressionGlobal => {
            ThingSwitched::ByDebar(WhenSwitchedOff::MatchesDifferently)
        }
        EngineFeature::ExecutableSwizzorCheck
        | EngineFeature::ArchiveChm
        | EngineFeature::ArchiveNsis
        | EngineFeature::ArchiveIso9660
        | EngineFeature::ArchiveXar
        | EngineFeature::ArchiveHfsPlus
        | EngineFeature::ArchiveEncrypted
        | EngineFeature::ArchiveMbr
        | EngineFeature::ArchiveGpt
        | EngineFeature::ArchiveApm
        | EngineFeature::ArchiveUdf
        | EngineFeature::DocumentMsXml
        | EngineFeature::OtherUuencoded
        | EngineFeature::OtherScriptEncoder
        | EngineFeature::OtherCryptFf
        | EngineFeature::OtherDataLossPrevention
        | EngineFeature::OtherMydoomLog
        | EngineFeature::OtherPartitionIntersection => ThingSwitched::DebarLacks,
        EngineFeature::ElfParsing
        | EngineFeature::DocumentOoxml
        | EngineFeature::DocumentOneNote
        | EngineFeature::OtherPrefiltering
        | EngineFeature::ProgramCompilerX86
        | EngineFeature::ProgramCompilerPpc
        | EngineFeature::ProgramCompilerArm
        | EngineFeature::StatisticsOff
        | EngineFeature::SectionStatisticsOff => ThingSwitched::ChangesNoDetection,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedSwitchLine;

impl fmt::Display for MalformedSwitchLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the switch bits are not written 0x followed by hexadecimal digits")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSwitchLine {
    NotASwitch,
    OutsideFunctionalityLevel,
    Applied(SwitchModule),
    AppliedButTurnsOnWhatDebarLacks(SwitchModule),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineSwitches {
    words: [u32; 11],
}

impl Default for EngineSwitches {
    fn default() -> Self {
        Self {
            words: MODULES.map(|(_, _, default)| default),
        }
    }
}

impl EngineSwitches {
    fn slot(module: SwitchModule) -> Option<usize> {
        MODULES.iter().position(|(_, known, _)| *known == module)
    }

    #[must_use]
    pub fn is_on(&self, (module, bit): (SwitchModule, u32)) -> bool {
        Self::slot(module)
            .and_then(|slot| self.words.get(slot))
            .is_some_and(|word| word & bit != 0)
    }

    #[must_use]
    pub fn runs_programs(&self) -> bool {
        Self::slot(SwitchModule::Programs)
            .and_then(|slot| self.words.get(slot))
            .is_some_and(|word| word & PROGRAM_ENGINES != 0)
    }

    pub fn turned_off(
        &self,
    ) -> impl Iterator<Item = (SwitchModule, EngineFeature, WhenSwitchedOff)> + '_ {
        FEATURES
            .iter()
            .filter(|(module, bit, feature)| {
                !self.is_on((*module, *bit))
                    && (*feature != EngineFeature::ProgramInterpreter || !self.runs_programs())
            })
            .filter_map(|(module, _, feature)| match thing_switched(*feature) {
                ThingSwitched::ByDebar(debar) => Some((*module, *feature, debar)),
                ThingSwitched::DebarLacks | ThingSwitched::ChangesNoDetection => None,
            })
    }

    #[must_use]
    pub fn enabled_features(&self) -> Vec<EngineFeature> {
        FEATURES
            .iter()
            .filter(|(module, bit, _)| self.is_on((*module, *bit)))
            .map(|(_, _, feature)| *feature)
            .collect()
    }

    pub fn read_line(&mut self, line: &[u8]) -> Result<ReadSwitchLine, MalformedSwitchLine> {
        let Some((prefix, module, default)) = MODULES
            .iter()
            .find(|(prefix, _, _)| line.starts_with(prefix))
            .copied()
        else {
            return Ok(ReadSwitchLine::NotASwitch);
        };
        if !level_applies(line) {
            return Ok(ReadSwitchLine::OutsideFunctionalityLevel);
        }
        let bits = line.get(prefix.len()..).unwrap_or_default();
        let value = bits
            .strip_prefix(b"0x")
            .and_then(scanned_hexadecimal)
            .ok_or(MalformedSwitchLine)?;
        if let Some(word) = Self::slot(module).and_then(|slot| self.words.get_mut(slot)) {
            *word = value;
        }
        let turned_on = value & !default;
        let lacks_what_it_turns_on = FEATURES.iter().any(|(switched_by, bit, feature)| {
            *switched_by == module
                && turned_on & bit != 0
                && thing_switched(*feature) == ThingSwitched::DebarLacks
        });
        Ok(if lacks_what_it_turns_on {
            ReadSwitchLine::AppliedButTurnsOnWhatDebarLacks(module)
        } else {
            ReadSwitchLine::Applied(module)
        })
    }
}

fn level_applies(line: &[u8]) -> bool {
    let fields: Vec<&[u8]> = line
        .split(|byte| *byte == b':')
        .filter(|field| !field.is_empty())
        .collect();
    let level = |index: usize| {
        fields.get(index).map(|field| {
            field
                .first()
                .is_some_and(u8::is_ascii_digit)
                .then(|| leading_number(field))
        })
    };
    match (level(2), level(3)) {
        (None, _) => true,
        (Some(None), _) | (_, Some(None)) => false,
        (Some(Some(lowest)), None) => !outside_the_functionality_level(Some(lowest), None),
        (Some(Some(lowest)), Some(Some(highest))) => {
            !outside_the_functionality_level(Some(lowest), Some(highest))
        }
    }
}
