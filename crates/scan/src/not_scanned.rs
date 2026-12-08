use debar_formats::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use debar_image::ObjectKind;

use crate::report::LayerId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotScannedCause {
    NotBuilt,
    Encrypted,
    Limit,
}

impl NotScannedCause {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotBuilt => "not-built",
            Self::Encrypted => "encrypted",
            Self::Limit => "limit",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentNotScanned {
    pub first: LayerId,
    pub what: &'static str,
    pub cause: NotScannedCause,
    pub count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeftUnscanned {
    pub what: &'static str,
    pub cause: NotScannedCause,
}

pub(crate) struct KindLeftUnopened {
    kind: ObjectKind,
    what: &'static str,
    only_when_it_starts_with: &'static [&'static [u8]],
}

pub(crate) const OBJECT_FOUND_PAST_THE_RECORDED_COUNT: LeftUnscanned = LeftUnscanned {
    what: "object-found-past-the-recorded-count",
    cause: NotScannedCause::Limit,
};

const ANY_START: &[&[u8]] = &[];
const COMPRESSED_FLASH_STARTS: &[&[u8]] = &[b"CWS", b"ZWS"];
pub(crate) const LONGEST_START_TESTED: u64 = 3;

const fn unopened(kind: ObjectKind, what: &'static str) -> KindLeftUnopened {
    KindLeftUnopened {
        kind,
        what,
        only_when_it_starts_with: ANY_START,
    }
}

const KINDS_LEFT_UNOPENED: [KindLeftUnopened; 41] = [
    unopened(ObjectKind::Rar, "rar-archive"),
    unopened(ObjectKind::RarSelfExtracting, "rar-archive"),
    unopened(ObjectKind::Arj, "arj-archive"),
    unopened(ObjectKind::ArjSelfExtracting, "arj-archive"),
    unopened(ObjectKind::Lha, "lha-archive"),
    unopened(ObjectKind::Alz, "alz-archive"),
    unopened(ObjectKind::Egg, "egg-archive"),
    unopened(ObjectKind::EggSelfExtracting, "egg-archive"),
    unopened(ObjectKind::Xar, "xar-archive"),
    unopened(ObjectKind::CpioOld, "cpio-archive"),
    unopened(ObjectKind::CpioOdc, "cpio-archive"),
    unopened(ObjectKind::CpioNewc, "cpio-archive"),
    unopened(ObjectKind::CpioCrc, "cpio-archive"),
    unopened(ObjectKind::MicrosoftHelp, "chm-file"),
    unopened(ObjectKind::MicrosoftSzdd, "szdd-file"),
    unopened(ObjectKind::Tnef, "tnef-file"),
    unopened(ObjectKind::BinHex, "binhex-file"),
    unopened(ObjectKind::SymbianInstaller, "sis-file"),
    unopened(ObjectKind::Iso9660, "iso-9660-image"),
    unopened(ObjectKind::Udf, "udf-image"),
    unopened(ObjectKind::AppleDiskImage, "dmg-image"),
    unopened(ObjectKind::HfsPlusPartition, "hfs-plus-partition"),
    unopened(ObjectKind::GuidPartitionTable, "gpt-partition-table"),
    unopened(ObjectKind::ApplePartitionMap, "apple-partition-map"),
    unopened(ObjectKind::MasterBootRecord, "mbr-partition-table"),
    unopened(ObjectKind::NullsoftInstaller, "nsis-installer"),
    unopened(ObjectKind::AutoIt, "autoit-script"),
    unopened(ObjectKind::InstallShieldMsi, "installshield-installer"),
    unopened(ObjectKind::XmlWord, "word-2003-xml-document"),
    unopened(ObjectKind::XmlSpreadsheet, "excel-2003-xml-document"),
    unopened(ObjectKind::XmlDataPackage, "xdp-package"),
    unopened(ObjectKind::Hangul3, "hwp-document"),
    unopened(ObjectKind::XmlHangul, "hwp-xml-document"),
    unopened(ObjectKind::HangulOle2, "hwp-ole2-document"),
    unopened(ObjectKind::OneNote, "onenote-document"),
    unopened(ObjectKind::RichText, "rtf-document"),
    unopened(ObjectKind::HtmlUtf16, "utf-16-web-page"),
    unopened(ObjectKind::Uuencoded, "uuencoded-file"),
    unopened(ObjectKind::ScriptEncoded, "encoded-script"),
    unopened(ObjectKind::CryptFf, "cryptff-file"),
    KindLeftUnopened {
        kind: ObjectKind::Flash,
        what: "compressed-flash-file",
        only_when_it_starts_with: COMPRESSED_FLASH_STARTS,
    },
];

pub(crate) fn kind_left_unopened(kind: ObjectKind) -> Option<&'static KindLeftUnopened> {
    KINDS_LEFT_UNOPENED.iter().find(|row| row.kind == kind)
}

impl KindLeftUnopened {
    pub(crate) const fn depends_on_its_start(&self) -> bool {
        !self.only_when_it_starts_with.is_empty()
    }

    pub(crate) fn left_unscanned_when_it_starts(&self, start: &[u8]) -> Option<LeftUnscanned> {
        let holds = !self.depends_on_its_start()
            || self
                .only_when_it_starts_with
                .iter()
                .any(|expected| start.starts_with(expected));
        holds.then_some(LeftUnscanned {
            what: self.what,
            cause: NotScannedCause::NotBuilt,
        })
    }
}

pub(crate) const fn left_unscanned_by(fact: Fact) -> Option<LeftUnscanned> {
    match fact {
        Fact::Encrypted {
            content: EncryptedContent::Archive,
            ..
        } => Some(LeftUnscanned {
            what: "encrypted-archive-member",
            cause: NotScannedCause::Encrypted,
        }),
        Fact::Encrypted {
            content: EncryptedContent::Document,
            ..
        } => Some(LeftUnscanned {
            what: "encrypted-document",
            cause: NotScannedCause::Encrypted,
        }),
        Fact::Unsupported(Unsupported::CompressionMethod) => Some(LeftUnscanned {
            what: "zip-member-compression-method",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::HangulDocument) => Some(LeftUnscanned {
            what: "hwp-ole2-document",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Macros(MacroLanguage::SpreadsheetFormulas) => Some(LeftUnscanned {
            what: "excel-4-macro-sheet",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Macros(MacroLanguage::VisualBasic)
        | Fact::Script(_)
        | Fact::ExecutableContent
        | Fact::DocumentAction(_)
        | Fact::ExternalLink
        | Fact::KindDisagreesWithName
        | Fact::Expansion { .. }
        | Fact::OverlappingParts
        | Fact::ObfuscatedNames
        | Fact::BrokenStructure { .. } => None,
    }
}
