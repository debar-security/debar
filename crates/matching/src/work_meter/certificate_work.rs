use super::instructions::{all_of, as_count, each};

const INSTRUCTIONS_FOR_A_CERTIFICATE_FIELD_READ: u64 = 500;
const INSTRUCTIONS_FOR_TWO_CERTIFICATES_COMPARED: u64 = 50;
const INSTRUCTIONS_FOR_A_CHECK_LOOKED_UP_AND_REMEMBERED: u64 = 4_000;
const INSTRUCTIONS_FOR_A_BYTE_OF_A_CHECK: u64 = 52;
const BYTES_IN_A_DIGIT: usize = 8;
const INSTRUCTIONS_FOR_A_MODULAR_PRODUCT: u64 = 2_000;
const INSTRUCTIONS_FOR_A_DIGIT_OF_A_MODULUS: u64 = 420;
const INSTRUCTIONS_FOR_TWO_DIGITS_MULTIPLIED: u64 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateWork {
    FieldRead,
    Compared { pairs: usize },
    CheckRemembered { bytes: usize },
    MultipliedModulo { modulus_bytes: usize },
}

impl CertificateWork {
    pub(super) fn instructions(self) -> u64 {
        match self {
            Self::FieldRead => INSTRUCTIONS_FOR_A_CERTIFICATE_FIELD_READ,
            Self::Compared { pairs } => each(pairs, INSTRUCTIONS_FOR_TWO_CERTIFICATES_COMPARED),
            Self::CheckRemembered { bytes } => each(bytes, INSTRUCTIONS_FOR_A_BYTE_OF_A_CHECK)
                .saturating_add(INSTRUCTIONS_FOR_A_CHECK_LOOKED_UP_AND_REMEMBERED),
            Self::MultipliedModulo { modulus_bytes } => {
                instructions_to_multiply_modulo(as_count(modulus_bytes.div_ceil(BYTES_IN_A_DIGIT)))
            }
        }
    }
}

fn instructions_to_multiply_modulo(digits: u64) -> u64 {
    all_of(&[
        (1, INSTRUCTIONS_FOR_A_MODULAR_PRODUCT),
        (digits, INSTRUCTIONS_FOR_A_DIGIT_OF_A_MODULUS),
        (
            digits.saturating_mul(digits),
            INSTRUCTIONS_FOR_TWO_DIGITS_MULTIPLIED,
        ),
    ])
}
