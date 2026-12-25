use debar_formats::{
    EncryptedContent, Fact, FileSystemVolume, LeftByASwitch, MacroLanguage, UnopenedFormat,
    Unsupported, XmlDocument,
};
use debar_image::{EngineFeature, ObjectKind};

use crate::report::LayerId;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotScannedCause {
    NotBuilt,
    Encrypted,
    Limit,
    ProgramFault,
    ProgramStop,
    Damage,
    Unsupported,
    SwitchedOff(SwitchedOff),
    NotAccountedFor,
    SwitchedOffByTheDatabases(EngineFeature),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchedOff {
    PictureHashes,
    SignaturePrograms,
    UnsignedPrograms,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WhatWasNotScanned {
    Content(&'static str),
    SignatureProgram(String),
    Fact(&'static str),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentNotScanned {
    pub first: LayerId,
    pub what: WhatWasNotScanned,
    pub cause: NotScannedCause,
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
    UuencodedLines,
}

pub(crate) const BYTES_IN_USE: LeftUnscanned = LeftUnscanned {
    what: "bytes-in-use",
    cause: NotScannedCause::NotAccountedFor,
};
pub(crate) const CONTENT_NOT_HANDED_ON: LeftUnscanned = LeftUnscanned {
    what: "content-found-and-not-handed-on",
    cause: NotScannedCause::NotAccountedFor,
};
pub(crate) const PART_NOT_READ_WHOLE: LeftUnscanned = LeftUnscanned {
    what: "part-not-read-whole",
    cause: NotScannedCause::NotAccountedFor,
};
pub(crate) const ACCOUNT_NOT_CHECKED: LeftUnscanned = LeftUnscanned {
    what: "account-of-what-was-scanned",
    cause: NotScannedCause::Limit,
};

pub(crate) const OBJECT_FOUND_PAST_THE_RECORDED_COUNT: LeftUnscanned = LeftUnscanned {
    what: "object-found-past-the-recorded-count",
    cause: NotScannedCause::Limit,
};

const UUENCODED_FILE: &str = "uuencoded-file";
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

const COMPRESSED_FLASH_FILE: KindLeftUnopened = KindLeftUnopened {
    only_when_it_starts_with: COMPRESSED_FLASH_STARTS,
    ..content("compressed-flash-file")
};

const fn content_shown_by(what: &'static str, structure: Structure) -> KindLeftUnopened {
    KindLeftUnopened {
        shown_by: Some(structure),
        ..content(what)
    }
}

const fn recorded_inside(kind: KindLeftUnopened) -> KindLeftUnopened {
    KindLeftUnopened {
        found_inside: FoundInside::Recorded,
        ..kind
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
        ObjectKind::BtrfsVolume => Some(content("btrfs-volume")),
        ObjectKind::Arj => Some(content("arj-archive")),
        ObjectKind::ArjSelfExtracting => Some(recorded_inside(content_shown_by(
            "arj-archive",
            Structure::ArjMainHeader,
        ))),
        ObjectKind::Egg | ObjectKind::EggSelfExtracting => Some(content("egg-archive")),
        ObjectKind::SelfExtracting => Some(content("self-extracting-archive")),
        ObjectKind::Lha => Some(content("lha-archive")),
        ObjectKind::Alz => Some(content("alz-archive")),
        ObjectKind::Xar => Some(content("xar-archive")),
        ObjectKind::MicrosoftHelp => Some(content("chm-file")),
        ObjectKind::MicrosoftSzdd => Some(content("szdd-file")),
        ObjectKind::Tnef => Some(content("tnef-file")),
        ObjectKind::BinHex | ObjectKind::BinHexDataInAText => Some(content("binhex-file")),
        ObjectKind::SymbianInstaller => Some(content("sis-file")),
        ObjectKind::Iso9660 => Some(content("iso-9660-image")),
        ObjectKind::Udf => Some(content("udf-image")),
        ObjectKind::AppleDiskImage => Some(content("dmg-image")),
        ObjectKind::AnyPartition => Some(content("partition")),
        ObjectKind::HfsPlusPartition => Some(content("hfs-plus-partition")),
        ObjectKind::GuidPartitionTable => Some(content("gpt-partition-table")),
        ObjectKind::ApplePartitionMap => Some(content("apple-partition-map")),
        ObjectKind::MasterBootRecord => Some(content_shown_by(
            "mbr-partition-table",
            Structure::MbrPartitionTable,
        )),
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
        ObjectKind::Uuencoded => Some(content_shown_by(UUENCODED_FILE, Structure::UuencodedLines)),
        ObjectKind::UuencodedDataInAText => Some(content(UUENCODED_FILE)),
        ObjectKind::ScriptEncoded | ObjectKind::EncodedScriptInAText => {
            Some(content("encoded-script"))
        }
        ObjectKind::CryptFf => Some(content("cryptff-file")),
        ObjectKind::RichText => Some(content("rtf-document")),
        ObjectKind::Flash => Some(COMPRESSED_FLASH_FILE),
    }
}

pub(crate) const fn opened_only_with(kind: ObjectKind) -> Option<EngineFeature> {
    match kind {
        ObjectKind::Html | ObjectKind::HtmlUtf16 => Some(EngineFeature::DocumentHtml),
        ObjectKind::Mail | ObjectKind::Mhtml => Some(EngineFeature::MailMbox),
        ObjectKind::Pdf | ObjectKind::XmlDataPackage => Some(EngineFeature::DocumentPdf),
        ObjectKind::Ole2 => Some(EngineFeature::ArchiveOle2),
        ObjectKind::Zip
        | ObjectKind::OfficeOpenWord
        | ObjectKind::OfficeOpenPresentation
        | ObjectKind::OfficeOpenSpreadsheet
        | ObjectKind::HangulOpen
        | ObjectKind::ZipSelfExtracting => Some(EngineFeature::ArchiveZip),
        ObjectKind::Gzip => Some(EngineFeature::ArchiveGzip),
        ObjectKind::Bzip2 => Some(EngineFeature::ArchiveBzip2),
        ObjectKind::Xz => Some(EngineFeature::ArchiveXz),
        ObjectKind::SevenZip | ObjectKind::SevenZipSelfExtracting => {
            Some(EngineFeature::ArchiveSevenZip)
        }
        ObjectKind::MicrosoftCabinet | ObjectKind::CabinetSelfExtracting => {
            Some(EngineFeature::ArchiveCab)
        }
        ObjectKind::PosixTar | ObjectKind::OldTar => Some(EngineFeature::ArchiveTar),
        ObjectKind::CpioOld | ObjectKind::CpioOdc | ObjectKind::CpioNewc | ObjectKind::CpioCrc => {
            Some(EngineFeature::ArchiveCpio)
        }
        ObjectKind::Rar
        | ObjectKind::RarSelfExtracting
        | ObjectKind::Rar5SelfExtracting
        | ObjectKind::Rar14SelfExtracting
        | ObjectKind::Rar4FoundByDebarAlone => Some(EngineFeature::ArchiveRar),
        ObjectKind::Arj | ObjectKind::ArjSelfExtracting => Some(EngineFeature::ArchiveArj),
        ObjectKind::Egg | ObjectKind::EggSelfExtracting => Some(EngineFeature::ArchiveEgg),
        ObjectKind::Lha => Some(EngineFeature::ArchiveLha),
        ObjectKind::Alz => Some(EngineFeature::ArchiveAlz),
        ObjectKind::Xar => Some(EngineFeature::ArchiveXar),
        ObjectKind::MicrosoftHelp => Some(EngineFeature::ArchiveChm),
        ObjectKind::MicrosoftSzdd => Some(EngineFeature::ArchiveSzdd),
        ObjectKind::Tnef => Some(EngineFeature::MailTnef),
        ObjectKind::BinHex | ObjectKind::BinHexDataInAText => Some(EngineFeature::ArchiveBinhex),
        ObjectKind::SymbianInstaller => Some(EngineFeature::ArchiveSis),
        ObjectKind::Iso9660 => Some(EngineFeature::ArchiveIso9660),
        ObjectKind::Udf => Some(EngineFeature::ArchiveUdf),
        ObjectKind::AppleDiskImage => Some(EngineFeature::ArchiveDmg),
        ObjectKind::HfsPlusPartition => Some(EngineFeature::ArchiveHfsPlus),
        ObjectKind::GuidPartitionTable => Some(EngineFeature::ArchiveGpt),
        ObjectKind::ApplePartitionMap => Some(EngineFeature::ArchiveApm),
        ObjectKind::MasterBootRecord => Some(EngineFeature::ArchiveMbr),
        ObjectKind::NullsoftInstaller => Some(EngineFeature::ArchiveNsis),
        ObjectKind::AutoIt => Some(EngineFeature::ArchiveAutoIt),
        ObjectKind::InstallShieldMsi => Some(EngineFeature::ArchiveInstallShield),
        ObjectKind::XmlWord | ObjectKind::XmlSpreadsheet => Some(EngineFeature::DocumentMsXml),
        ObjectKind::Hangul3 | ObjectKind::XmlHangul => Some(EngineFeature::DocumentHwp),
        ObjectKind::OneNote => Some(EngineFeature::DocumentOneNote),
        ObjectKind::Uuencoded | ObjectKind::UuencodedDataInAText => {
            Some(EngineFeature::OtherUuencoded)
        }
        ObjectKind::ScriptEncoded | ObjectKind::EncodedScriptInAText => {
            Some(EngineFeature::OtherScriptEncoder)
        }
        ObjectKind::CryptFf => Some(EngineFeature::OtherCryptFf),
        ObjectKind::Untyped
        | ObjectKind::Text
        | ObjectKind::TextUtf8
        | ObjectKind::TextUtf16LittleEndian
        | ObjectKind::TextUtf16BigEndian
        | ObjectKind::BinaryData
        | ObjectKind::BtrfsVolume
        | ObjectKind::Unreadable
        | ObjectKind::Elf
        | ObjectKind::MachO
        | ObjectKind::MachOUniversal
        | ObjectKind::WindowsExecutable
        | ObjectKind::Script
        | ObjectKind::RichText
        | ObjectKind::Flash
        | ObjectKind::HangulOle2
        | ObjectKind::SelfExtracting
        | ObjectKind::AnyPartition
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
    }
}

pub(crate) const fn left_by_a_switch(unopened: LeftByASwitch) -> LeftUnscanned {
    LeftUnscanned {
        what: match unopened {
            LeftByASwitch::RtfDocument => "rtf-document",
            LeftByASwitch::CompressedFlashFile => "compressed-flash-file",
            LeftByASwitch::MachOUniversalBinary => "mach-o-universal-binary",
            LeftByASwitch::UpxPackedImage => "upx-packed-image",
            LeftByASwitch::UpackPackedImage | LeftByASwitch::UpackPackedImageInTwoSections => {
                "upack-packed-image"
            }
            LeftByASwitch::FsgPackedImage => "fsg-packed-image",
            LeftByASwitch::NspackPackedImage => "nspack-packed-image",
            LeftByASwitch::MewPackedImage => "mew-packed-image",
            LeftByASwitch::PespinPackedImage => "pespin-packed-image",
            LeftByASwitch::PetitePackedImage => "petite-packed-image",
            LeftByASwitch::YcPackedImage => "yc-packed-image",
            LeftByASwitch::AspackPackedImage => "aspack-packed-image",
            LeftByASwitch::WwpackPackedImage => "wwpack-packed-image",
            LeftByASwitch::NormalisedText => "normalised-text",
            LeftByASwitch::WebPageScripts => "web-page-scripts",
            LeftByASwitch::LzwStreams => "pdf-lzw-streams",
        },
        cause: NotScannedCause::SwitchedOffByTheDatabases(unopened.feature()),
    }
}

pub(crate) const fn volume_left_unopened(volume: FileSystemVolume) -> LeftUnscanned {
    not_built(match volume {
        FileSystemVolume::HfsPlus => "hfs-plus-partition",
        FileSystemVolume::Apfs => "apfs-volume",
        FileSystemVolume::ExFat => "exfat-volume",
        FileSystemVolume::Ntfs => "ntfs-volume",
        FileSystemVolume::Fat => "fat-volume",
        FileSystemVolume::Hfs => "hfs-volume",
        FileSystemVolume::Ext => "ext-volume",
        FileSystemVolume::Xfs => "xfs-volume",
        FileSystemVolume::SquashFs => "squashfs-volume",
    })
}

pub(crate) const fn format_left_unopened(format: UnopenedFormat) -> LeftUnscanned {
    match format {
        UnopenedFormat::SymbianInstaller => not_built("sis-file"),
        UnopenedFormat::OneNote => not_built("onenote-document"),
        UnopenedFormat::Lha => not_built("lha-archive"),
        UnopenedFormat::AppleDiskImage => not_built("dmg-image"),
        UnopenedFormat::EncryptedAppleDiskImage => LeftUnscanned {
            what: "dmg-image",
            cause: NotScannedCause::Encrypted,
        },
    }
}

pub(crate) const fn xml_document_left_unopened(document: XmlDocument) -> LeftUnscanned {
    not_built(match document {
        XmlDocument::Word2003 => "word-2003-xml-document",
        XmlDocument::Excel2003 => "excel-2003-xml-document",
        XmlDocument::Hangul => "hwp-xml-document",
    })
}

impl KindLeftUnopened {
    pub(crate) const fn found_inside(&self) -> FoundInside {
        self.found_inside
    }

    pub(crate) const fn shown_by(&self) -> Option<Structure> {
        self.shown_by
    }

    pub(crate) const fn left_unscanned(&self, cause: NotScannedCause) -> LeftUnscanned {
        LeftUnscanned {
            what: self.what,
            cause,
        }
    }

    pub(crate) const fn depends_on_its_start(&self) -> bool {
        !self.only_when_it_starts_with.is_empty()
    }

    pub(crate) fn holds_when_it_starts(&self, start: &[u8]) -> bool {
        !self.depends_on_its_start()
            || self
                .only_when_it_starts_with
                .iter()
                .any(|expected| start.starts_with(expected))
    }
}

const fn not_built(what: &'static str) -> LeftUnscanned {
    LeftUnscanned {
        what,
        cause: NotScannedCause::NotBuilt,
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
        Fact::Encrypted {
            content: EncryptedContent::MailPart,
            ..
        } => Some(LeftUnscanned {
            what: "encrypted-mail-part",
            cause: NotScannedCause::Encrypted,
        }),
        Fact::Unsupported(Unsupported::CompressionMethod) => {
            Some(not_built("zip-member-compression-method"))
        }
        Fact::Unsupported(Unsupported::HangulDocument) => Some(not_built("hwp-ole2-document")),
        Fact::Unsupported(Unsupported::MacroSheetInABookStream) => {
            Some(not_built("excel-4-macro-sheet"))
        }
        Fact::Unsupported(Unsupported::RtfContentOutsideObjectData) => {
            Some(not_built("rtf-content-outside-object-data"))
        }
        Fact::Unsupported(Unsupported::WebPageCutShortAtAStyleEnd) => {
            Some(not_built("web-page-cut-short-at-a-style-end"))
        }
        Fact::Unsupported(Unsupported::WebPageStyleAfterUndecodableData) => {
            Some(not_built("web-page-style-after-undecodable-data"))
        }
        Fact::Unsupported(Unsupported::WebPageViewsAfterATrustedView) => {
            Some(not_built("web-page-views-after-a-trusted-view"))
        }
        Fact::Unsupported(Unsupported::Zip64MemberSizes) => Some(not_built("zip64-member-sizes")),
        Fact::Unsupported(Unsupported::VbaProjectWithoutUnicodeModuleNames) => {
            Some(not_built("vba-project-without-unicode-module-names"))
        }
        Fact::Unsupported(Unsupported::SmimeMessage) => Some(not_built("s-mime-message")),
        Fact::Unsupported(Unsupported::MailMessageFragment) => {
            Some(not_built("mail-message-fragment"))
        }
        Fact::Unsupported(Unsupported::BinhexFile) => Some(not_built("binhex-file")),
        Fact::Unsupported(Unsupported::UuencodedText) => Some(not_built("uuencoded-file")),
        Fact::Unsupported(Unsupported::VbaProjectCodePage) => {
            Some(not_built("vba-project-code-page"))
        }
        Fact::Unsupported(Unsupported::InnoSetupInstaller) => {
            Some(not_built("inno-setup-installer"))
        }
        Fact::Unsupported(Unsupported::InstallShieldInstaller) => {
            Some(not_built("installshield-installer"))
        }
        Fact::Macros(MacroLanguage::SpreadsheetFormulas | MacroLanguage::VisualBasic)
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
