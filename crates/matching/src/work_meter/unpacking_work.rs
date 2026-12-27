use super::instructions::INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS;

const UNITS_CHARGED_TOGETHER: u64 = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackingStep {
    ByteStored,
    CopyBegun,
    TagByteRead,
    BitFieldRead,
    CodeBitWalked,
    RangeCoderBitRead,
    AddressWrapped,
    WordRead,
    PlaceLookedAt,
    ProgramStepRun,
    ByteChecksummed,
}

impl UnpackingStep {
    const fn instructions(self) -> u64 {
        match self {
            Self::ByteStored | Self::ProgramStepRun => 35,
            Self::CopyBegun => 110,
            Self::TagByteRead => 130,
            Self::BitFieldRead => 40,
            Self::CodeBitWalked => 25,
            Self::RangeCoderBitRead | Self::AddressWrapped | Self::WordRead => 45,
            Self::PlaceLookedAt => 30,
            Self::ByteChecksummed => 75,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnpackingSteps {
    instructions: u64,
}

impl UnpackingSteps {
    #[inline]
    pub const fn take(&mut self, step: UnpackingStep, times: u64) {
        self.instructions = self
            .instructions
            .saturating_add(step.instructions().saturating_mul(times));
    }

    #[must_use]
    #[inline]
    pub const fn are_due(self) -> bool {
        self.instructions
            >= UNITS_CHARGED_TOGETHER.saturating_mul(INSTRUCTIONS_FOR_A_UNIT_ON_THE_CORPUS)
    }

    pub(super) const fn instructions(self) -> u64 {
        self.instructions
    }
}
