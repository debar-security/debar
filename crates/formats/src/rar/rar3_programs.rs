#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Program {
    Delta,
    X86Calls,
    X86CallsAndJumps,
    Itanium,
    Picture,
    Audio,
    Unknown,
}

struct Fingerprint {
    bytes: usize,
    crc: u32,
    of: Program,
}

const FINGERPRINTS: [Fingerprint; 6] = [
    Fingerprint {
        bytes: 29,
        crc: 0x0e06_077d,
        of: Program::Delta,
    },
    Fingerprint {
        bytes: 53,
        crc: 0xad57_6887,
        of: Program::X86Calls,
    },
    Fingerprint {
        bytes: 57,
        crc: 0x3cd7_e57e,
        of: Program::X86CallsAndJumps,
    },
    Fingerprint {
        bytes: 120,
        crc: 0x3769_893f,
        of: Program::Itanium,
    },
    Fingerprint {
        bytes: 149,
        crc: 0x1c2c_5dc8,
        of: Program::Picture,
    },
    Fingerprint {
        bytes: 216,
        crc: 0xbc85_e701,
        of: Program::Audio,
    },
];

pub fn program_recognised(code: &[u8]) -> Program {
    let parity = code.iter().fold(0u8, |parity, byte| parity ^ byte);
    let same_length = FINGERPRINTS.iter().find(|known| known.bytes == code.len());
    let Some(known) = same_length.filter(|_| parity == 0) else {
        return Program::Unknown;
    };
    let mut crc = flate2::Crc::new();
    crc.update(code);
    if crc.sum() == known.crc {
        known.of
    } else {
        Program::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_with_no_known_fingerprint_is_unknown() {
        assert_eq!(
            program_recognised(&[0x11 ^ 0x22 ^ 0x33, 0x11, 0x22, 0x33]),
            Program::Unknown
        );
        assert_eq!(program_recognised(&[0; 29]), Program::Unknown);
        assert_eq!(program_recognised(&[]), Program::Unknown);
    }
}
