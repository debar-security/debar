#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentFlag {
    VersionUnusual,
    HeaderNotFirst,
    CrossReferenceNotFound,
    ObjectsPastTheCount,
    FilterRepeated,
    CompressedDataDamaged,
    CompressedDataStartsLate,
    StreamStartsWithAReturn,
    AsciiDataDamaged,
    ReferenceToNoObject,
    CommonNameEscaped,
    FilterUnknown,
    FiltersMany,
    OpensWithAnAction,
    LengthTooShort,
    Encrypted,
    Linearized,
    Decryptable,
    LaunchesAProgram,
}

impl DocumentFlag {
    const fn bit(self) -> u32 {
        match self {
            Self::VersionUnusual => 0x1,
            Self::HeaderNotFirst => 0x2,
            Self::CrossReferenceNotFound => 0x4,
            Self::ObjectsPastTheCount => 0x8,
            Self::FilterRepeated => 0x10,
            Self::CompressedDataDamaged => 0x20,
            Self::CompressedDataStartsLate => 0x40,
            Self::StreamStartsWithAReturn => 0x80,
            Self::AsciiDataDamaged => 0x100,
            Self::ReferenceToNoObject => 0x200,
            Self::CommonNameEscaped => 0x800,
            Self::FilterUnknown => 0x2000,
            Self::FiltersMany => 0x4000,
            Self::OpensWithAnAction => 0x8000,
            Self::LengthTooShort => 0x1_0000,
            Self::Encrypted => 0x2_0000,
            Self::Linearized => 0x4_0000,
            Self::Decryptable => 0x8_0000,
            Self::LaunchesAProgram => 0x10_0000,
        }
    }
}

const DAMAGE_AN_ENCRYPTION_EXPLAINS: [DocumentFlag; 3] = [
    DocumentFlag::CompressedDataStartsLate,
    DocumentFlag::StreamStartsWithAReturn,
    DocumentFlag::AsciiDataDamaged,
];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DocumentFlags(u32);

impl DocumentFlags {
    pub const NONE: Self = Self(0);

    pub const fn has(self, flag: DocumentFlag) -> bool {
        self.0 & flag.bit() != 0
    }

    pub const fn set(&mut self, flag: DocumentFlag) {
        self.0 |= flag.bit();
    }

    pub const fn without(self, flag: DocumentFlag) -> Self {
        Self(self.0 & !flag.bit())
    }

    pub const fn differ_on(self, others: Self, flags: [DocumentFlag; 2]) -> bool {
        let [first, second] = flags;
        (self.0 ^ others.0) & (first.bit() | second.bit()) != 0
    }

    pub const fn set_every_one_of(&mut self, others: Self) {
        self.0 |= others.0;
    }

    pub fn let_go_of_damage_an_encryption_explains(&mut self) {
        if self.has(DocumentFlag::Encrypted) {
            for flag in DAMAGE_AN_ENCRYPTION_EXPLAINS {
                *self = self.without(flag);
            }
        }
    }
}

impl From<u32> for DocumentFlags {
    fn from(word: u32) -> Self {
        Self(word)
    }
}

impl From<DocumentFlags> for u32 {
    fn from(flags: DocumentFlags) -> Self {
        flags.0
    }
}
