use debar_formats::{EncryptedContent, Fact, MacroLanguage, Unsupported};
use debar_image::ObjectKind;

use crate::report::LayerId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotScannedCause {
    NotBuilt,
    Encrypted,
    Limit,
    ProgramFault,
    Damage,
    Unsupported,
    SwitchedOff(SwitchedOff),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchedOff {
    PictureHashes,
    SignaturePrograms,
    UnsignedPrograms,
}

impl NotScannedCause {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotBuilt => "not-built",
            Self::Encrypted => "encrypted",
            Self::Limit => "limit",
            Self::ProgramFault => "program-fault",
            Self::Damage => "damage",
            Self::Unsupported => "unsupported",
            Self::SwitchedOff(_) => "setting",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatWasNotScanned {
    Content(&'static str),
    SignatureProgram(String),
    Fact(&'static str),
}

impl WhatWasNotScanned {
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Content(what) => what,
            Self::SignatureProgram(_) => "signature-program",
            Self::Fact(_) => "fact",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentNotScanned {
    pub first: LayerId,
    pub what: WhatWasNotScanned,
    pub cause: NotScannedCause,
    pub at_least: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LeftUnscanned {
    pub what: &'static str,
    pub cause: NotScannedCause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KindLeftUnopened {
    what: &'static str,
    only_when_it_starts_with: &'static [&'static [u8]],
    shown_by: Option<Structure>,
    found_inside: FoundInside,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FoundInside {
    LeftForItsOwnType,
    Recorded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Structure {
    ArjMainHeader,
    MbrPartitionTable,
}

pub(crate) const OBJECT_FOUND_PAST_THE_RECORDED_COUNT: LeftUnscanned = LeftUnscanned {
    what: "object-found-past-the-recorded-count",
    cause: NotScannedCause::Limit,
};

const ANY_START: &[&[u8]] = &[];
const COMPRESSED_FLASH_STARTS: &[&[u8]] = &[b"CWS", b"ZWS"];
pub(crate) const LONGEST_START_TESTED: u64 = 3;

const fn content(what: &'static str) -> KindLeftUnopened {
    KindLeftUnopened {
        what,
        only_when_it_starts_with: ANY_START,
        shown_by: None,
        found_inside: FoundInside::LeftForItsOwnType,
    }
}

pub(crate) const fn kind_left_unopened(kind: ObjectKind) -> Option<KindLeftUnopened> {
    match kind {
        ObjectKind::Untyped
        | ObjectKind::Text
        | ObjectKind::TextUtf8
        | ObjectKind::TextUtf16LittleEndian
        | ObjectKind::TextUtf16BigEndian
        | ObjectKind::BinaryData
        | ObjectKind::Unreadable
        | ObjectKind::Elf
        | ObjectKind::MachO
        | ObjectKind::Graphics
        | ObjectKind::Gif
        | ObjectKind::Png
        | ObjectKind::Jpeg
        | ObjectKind::Tiff
        | ObjectKind::Riff
        | ObjectKind::JavaClass
        | ObjectKind::ScannerMetadata
        | ObjectKind::PostScript
        | ObjectKind::PythonCompiled
        | ObjectKind::AiModel
        | ObjectKind::WindowsShortcut
        | ObjectKind::Other
        | ObjectKind::Ignored => None,
        ObjectKind::WindowsExecutable => Some(content("windows-executable")),
        ObjectKind::MachOUniversal => Some(content("mach-o-universal-binary")),
        ObjectKind::Script => Some(content("script")),
        ObjectKind::Html => Some(content("web-page")),
        ObjectKind::Mail | ObjectKind::Mhtml => Some(content("mail-message")),
        ObjectKind::Pdf => Some(content("pdf-document")),
        ObjectKind::Ole2 => Some(content("ole2-document")),
        ObjectKind::Zip
        | ObjectKind::OfficeOpenWord
        | ObjectKind::OfficeOpenPresentation
        | ObjectKind::OfficeOpenSpreadsheet
        | ObjectKind::HangulOpen
        | ObjectKind::ZipSelfExtracting => Some(content("zip-archive")),
        ObjectKind::Gzip => Some(content("gzip-file")),
        ObjectKind::Bzip2 => Some(content("bzip2-file")),
        ObjectKind::Xz => Some(content("xz-file")),
        ObjectKind::SevenZip | ObjectKind::SevenZipSelfExtracting => Some(content("7z-archive")),
        ObjectKind::MicrosoftCabinet | ObjectKind::CabinetSelfExtracting => {
            Some(content("cab-archive"))
        }
        ObjectKind::PosixTar | ObjectKind::OldTar => Some(content("tar-archive")),
        ObjectKind::CpioOld | ObjectKind::CpioOdc | ObjectKind::CpioNewc | ObjectKind::CpioCrc => {
            Some(content("cpio-archive"))
        }
        ObjectKind::Rar
        | ObjectKind::RarSelfExtracting
        | ObjectKind::Rar5SelfExtracting
        | ObjectKind::Rar14SelfExtracting
        | ObjectKind::Rar4FoundByDebarAlone => Some(content("rar-archive")),
        ObjectKind::Arj => Some(content("arj-archive")),
        ObjectKind::ArjSelfExtracting => Some(KindLeftUnopened {
            shown_by: Some(Structure::ArjMainHeader),
            found_inside: FoundInside::Recorded,
            ..content("arj-archive")
        }),
        ObjectKind::Egg | ObjectKind::EggSelfExtracting => Some(content("egg-archive")),
        ObjectKind::SelfExtracting => Some(content("self-extracting-archive")),
        ObjectKind::Lha => Some(content("lha-archive")),
        ObjectKind::Alz => Some(content("alz-archive")),
        ObjectKind::Xar => Some(content("xar-archive")),
        ObjectKind::MicrosoftHelp => Some(content("chm-file")),
        ObjectKind::MicrosoftSzdd => Some(content("szdd-file")),
        ObjectKind::Tnef => Some(content("tnef-file")),
        ObjectKind::BinHex => Some(content("binhex-file")),
        ObjectKind::SymbianInstaller => Some(content("sis-file")),
        ObjectKind::Iso9660 => Some(content("iso-9660-image")),
        ObjectKind::Udf => Some(content("udf-image")),
        ObjectKind::AppleDiskImage => Some(content("dmg-image")),
        ObjectKind::AnyPartition => Some(content("partition")),
        ObjectKind::HfsPlusPartition => Some(content("hfs-plus-partition")),
        ObjectKind::GuidPartitionTable => Some(content("gpt-partition-table")),
        ObjectKind::ApplePartitionMap => Some(content("apple-partition-map")),
        ObjectKind::MasterBootRecord => Some(KindLeftUnopened {
            shown_by: Some(Structure::MbrPartitionTable),
            ..content("mbr-partition-table")
        }),
        ObjectKind::NullsoftInstaller => Some(content("nsis-installer")),
        ObjectKind::AutoIt => Some(content("autoit-script")),
        ObjectKind::InstallShieldMsi => Some(content("installshield-installer")),
        ObjectKind::XmlWord => Some(content("word-2003-xml-document")),
        ObjectKind::XmlSpreadsheet => Some(content("excel-2003-xml-document")),
        ObjectKind::XmlDataPackage => Some(content("xdp-package")),
        ObjectKind::Hangul3 => Some(content("hwp-document")),
        ObjectKind::XmlHangul => Some(content("hwp-xml-document")),
        ObjectKind::HangulOle2 => Some(content("hwp-ole2-document")),
        ObjectKind::OneNote => Some(content("onenote-document")),
        ObjectKind::HtmlUtf16 => Some(content("utf-16-web-page")),
        ObjectKind::Uuencoded => Some(content("uuencoded-file")),
        ObjectKind::ScriptEncoded => Some(content("encoded-script")),
        ObjectKind::CryptFf => Some(content("cryptff-file")),
        ObjectKind::RichText => Some(content("rtf-document")),
        ObjectKind::Flash => Some(KindLeftUnopened {
            only_when_it_starts_with: COMPRESSED_FLASH_STARTS,
            ..content("compressed-flash-file")
        }),
    }
}

impl KindLeftUnopened {
    pub(crate) const fn found_inside(&self) -> FoundInside {
        self.found_inside
    }

    pub(crate) const fn shown_by(&self) -> Option<Structure> {
        self.shown_by
    }

    pub(crate) const fn left_unscanned(&self) -> LeftUnscanned {
        LeftUnscanned {
            what: self.what,
            cause: NotScannedCause::NotBuilt,
        }
    }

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
        Fact::Unsupported(Unsupported::RtfDocument) => Some(LeftUnscanned {
            what: "rtf-document",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::CompressedFlashFile) => Some(LeftUnscanned {
            what: "compressed-flash-file",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::MachOUniversalBinary) => Some(LeftUnscanned {
            what: "mach-o-universal-binary",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::UpxPackedImage) => Some(LeftUnscanned {
            what: "upx-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::UpackPackedImage) => Some(LeftUnscanned {
            what: "upack-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::FsgPackedImage) => Some(LeftUnscanned {
            what: "fsg-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::NspackPackedImage) => Some(LeftUnscanned {
            what: "nspack-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::MewPackedImage) => Some(LeftUnscanned {
            what: "mew-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::PespinPackedImage) => Some(LeftUnscanned {
            what: "pespin-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::PetitePackedImage) => Some(LeftUnscanned {
            what: "petite-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::YcPackedImage) => Some(LeftUnscanned {
            what: "yc-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::AspackPackedImage) => Some(LeftUnscanned {
            what: "aspack-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::WwpackPackedImage) => Some(LeftUnscanned {
            what: "wwpack-packed-image",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::RtfContentOutsideObjectData) => Some(LeftUnscanned {
            what: "rtf-content-outside-object-data",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::WebPageCutShortAtAStyleEnd) => Some(LeftUnscanned {
            what: "web-page-cut-short-at-a-style-end",
            cause: NotScannedCause::NotBuilt,
        }),
        Fact::Unsupported(Unsupported::WebPageStyleAfterUndecodableData) => Some(LeftUnscanned {
            what: "web-page-style-after-undecodable-data",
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
