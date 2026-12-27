use debar_image::{EngineFeature, ObjectKind};

use crate::file_system_volume::FileSystemVolume;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fact {
    Macros(MacroLanguage),
    Script(ScriptLanguage),
    ExecutableContent,
    Encrypted {
        content: EncryptedContent,
        decryptable: bool,
    },
    DocumentAction(DocumentAction),
    ExternalLink,
    KindDisagreesWithName,
    Expansion {
        consumed: u64,
        produced: u64,
    },
    OverlappingParts,
    ObfuscatedNames,
    MarksOf(FileInfector),
    CursorHeaderOfAnotherSize,
    UnpackingReadsPastTheFile,
    BrokenStructure {
        at: u64,
    },
    BrokenUnlessOpenedAs {
        kind: ObjectKind,
        at: u64,
    },
    Unsupported(Unsupported),
    UnopenedVolume(FileSystemVolume),
    MarkedPartitionTable(PartitionTable),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileInfector {
    Parite,
    Kriz,
    MagistrA(MagistrBody),
    MagistrB(MagistrBody),
    Polipos,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MagistrBody {
    Whole,
    Damaged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroLanguage {
    VisualBasic,
    SpreadsheetFormulas,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptLanguage {
    JavaScript,
    VisualBasic,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptedContent {
    Archive,
    Document,
    MailPart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentAction {
    RunsScript,
    LaunchesProgram,
    ActsOnOpening,
    AttachesFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeftByASwitch {
    RtfDocument,
    OneNoteSection,
    WordXmlDocument,
    ExcelXmlDocument,
    HangulXmlDocument,
    XmlDataPackage,
    CompressedFlashFile,
    FilesInFlashFile,
    MachOUniversalBinary,
    XarArchive,
    NullsoftInstaller,
    UpxPackedImage,
    UpackPackedImage,
    UpackPackedImageInTwoSections,
    FsgPackedImage,
    NspackPackedImage,
    MewPackedImage,
    PespinPackedImage,
    PetitePackedImage,
    YcPackedImage,
    AspackPackedImage,
    WwpackPackedImage,
    NormalisedText,
    WebPageScripts,
    LzwStreams,
    BootRecord,
    GuidPartitionTable,
    ApplePartitionMap,
    EncryptedArchiveMember,
}

impl LeftByASwitch {
    #[must_use]
    pub const fn feature(self) -> EngineFeature {
        match self {
            Self::RtfDocument => EngineFeature::DocumentRtf,
            Self::OneNoteSection => EngineFeature::ArchiveSis,
            Self::WordXmlDocument | Self::ExcelXmlDocument => EngineFeature::DocumentMsXml,
            Self::HangulXmlDocument => EngineFeature::DocumentHwp,
            Self::XmlDataPackage => EngineFeature::DocumentPdf,
            Self::CompressedFlashFile | Self::FilesInFlashFile => EngineFeature::DocumentSwf,
            Self::MachOUniversalBinary => EngineFeature::MachOParsing,
            Self::XarArchive => EngineFeature::ArchiveXar,
            Self::NullsoftInstaller => EngineFeature::ArchiveNsis,
            Self::UpxPackedImage | Self::UpackPackedImageInTwoSections => EngineFeature::UnpackUpx,
            Self::UpackPackedImage => EngineFeature::UnpackUpack,
            Self::FsgPackedImage => EngineFeature::UnpackFsg,
            Self::NspackPackedImage => EngineFeature::UnpackNspack,
            Self::MewPackedImage => EngineFeature::UnpackMew,
            Self::PespinPackedImage => EngineFeature::UnpackPespin,
            Self::PetitePackedImage => EngineFeature::UnpackPetite,
            Self::YcPackedImage => EngineFeature::UnpackYc,
            Self::AspackPackedImage => EngineFeature::UnpackAspack,
            Self::WwpackPackedImage => EngineFeature::UnpackWwpack,
            Self::NormalisedText => EngineFeature::DocumentScript,
            Self::WebPageScripts => EngineFeature::DocumentJavaScriptNormalisation,
            Self::LzwStreams => EngineFeature::OtherLzw,
            Self::BootRecord => EngineFeature::ArchiveMbr,
            Self::GuidPartitionTable => EngineFeature::ArchiveGpt,
            Self::ApplePartitionMap => EngineFeature::ArchiveApm,
            Self::EncryptedArchiveMember => EngineFeature::ArchiveEncrypted,
        }
    }
}

debar_image::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PartitionTable {
        BootRecord,
        Guid,
        Apple,
    }
}

debar_image::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Unsupported {
        CompressionMethod,
        MacroSheetInABookStream,
        OneNoteSectionKeptOnADisk,
        RtfContentOutsideObjectData,
        WebPageCutShortAtAStyleEnd,
        WebPageStyleAfterUndecodableData,
        Zip64MemberSizes,
        VbaProjectWithoutUnicodeModuleNames,
        SmimeMessage,
        MailMessageFragment,
        BinhexFile,
        UuencodedText,
        VbaProjectCodePage,
        InnoSetupInstaller,
        InstallShieldInstaller,
        PartitionNoneRecognises,
    }
}
