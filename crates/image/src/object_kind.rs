crate::listed_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum ObjectKind {
        Untyped,
        Text,
        TextUtf8,
        TextUtf16LittleEndian,
        TextUtf16BigEndian,
        BinaryData,
        Unreadable,
        WindowsExecutable,
        Elf,
        MachO,
        MachOUniversal,
        PosixTar,
        OldTar,
        CpioOld,
        CpioOdc,
        CpioNewc,
        CpioCrc,
        Gzip,
        Zip,
        Bzip2,
        Rar,
        Arj,
        MicrosoftSzdd,
        Ole2,
        MicrosoftCabinet,
        MicrosoftHelp,
        SymbianInstaller,
        ScriptEncoded,
        Graphics,
        Gif,
        Png,
        Jpeg,
        Tiff,
        Riff,
        BinHex,
        Tnef,
        CryptFf,
        Pdf,
        Uuencoded,
        Script,
        HtmlUtf16,
        RichText,
        SevenZip,
        Flash,
        JavaClass,
        Xar,
        Xz,
        OfficeOpenWord,
        OfficeOpenPresentation,
        OfficeOpenSpreadsheet,
        ScannerMetadata,
        Hangul3,
        HangulOpen,
        PostScript,
        Egg,
        OneNote,
        PythonCompiled,
        Lha,
        AiModel,
        AnyPartition,
        HfsPlusPartition,
        MasterBootRecord,
        Html,
        Mail,
        SelfExtracting,
        ZipSelfExtracting,
        RarSelfExtracting,
        SevenZipSelfExtracting,
        CabinetSelfExtracting,
        ArjSelfExtracting,
        EggSelfExtracting,
        NullsoftInstaller,
        AutoIt,
        InstallShieldMsi,
        Iso9660,
        AppleDiskImage,
        GuidPartitionTable,
        ApplePartitionMap,
        XmlDataPackage,
        XmlWord,
        XmlSpreadsheet,
        XmlHangul,
        HangulOle2,
        Mhtml,
        WindowsShortcut,
        Udf,
        Alz,
        Other,
        Ignored,
        Rar5SelfExtracting,
        Rar14SelfExtracting,
        Rar4FoundByDebarAlone,
        SymbianPackageFoundByDebarAlone,
        InstallShieldCabinet,
        UuencodedDataInAText,
        BinHexDataInAText,
        EncodedScriptInAText,
        BtrfsVolume,
    }
}

impl ObjectKind {
    #[must_use]
    pub fn code(self) -> u16 {
        let position = Self::ALL.binary_search(&self).unwrap_or(0);
        u16::try_from(position).map_or(u16::MAX, |position| position.saturating_add(1))
    }

    #[must_use]
    pub const fn may_start_the_object_it_is_found_in(self) -> bool {
        matches!(
            self,
            Self::SymbianPackageFoundByDebarAlone | Self::InstallShieldCabinet
        )
    }

    #[must_use]
    pub const fn is_found_at_a_fixed_place_of_an_object(self) -> bool {
        self.may_start_the_object_it_is_found_in()
            || matches!(self, Self::Rar14SelfExtracting | Self::BtrfsVolume)
    }

    pub fn all_that_may_start_the_object_they_are_found_in() -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(|kind| kind.may_start_the_object_it_is_found_in())
    }

    #[must_use]
    pub fn from_code(code: u16) -> Option<Self> {
        Self::ALL.get(usize::from(code.checked_sub(1)?)).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kinds_code_follows_its_declaration_order() {
        assert!(ObjectKind::ALL.is_sorted());
    }
}
