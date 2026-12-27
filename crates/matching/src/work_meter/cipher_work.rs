const INSTRUCTIONS_FOR_A_CIPHER_KEYED: u64 = 5_000;
const INSTRUCTIONS_FOR_A_BYTE_CIPHERED: u64 = 20;
const INSTRUCTIONS_FOR_A_PASSWORD_BLOCK_HASHED: u64 = 900;
const INSTRUCTIONS_FOR_A_PASSWORD_TRIED: u64 = 280;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherWork {
    Keyed,
    Ciphered { bytes: u64 },
    PasswordHashed { blocks: u64 },
    PasswordTried,
}

impl CipherWork {
    pub(super) const fn instructions(self) -> u64 {
        match self {
            Self::Keyed => INSTRUCTIONS_FOR_A_CIPHER_KEYED,
            Self::Ciphered { bytes } => bytes.saturating_mul(INSTRUCTIONS_FOR_A_BYTE_CIPHERED),
            Self::PasswordHashed { blocks } => {
                blocks.saturating_mul(INSTRUCTIONS_FOR_A_PASSWORD_BLOCK_HASHED)
            }
            Self::PasswordTried => INSTRUCTIONS_FOR_A_PASSWORD_TRIED,
        }
    }
}
