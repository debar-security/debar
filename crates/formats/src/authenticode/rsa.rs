use debar_matching::{CertificateWork, SetupWork, WorkMeter};
use debar_platform::input::InputError;
use num_bigint::BigUint;
use num_traits::{CheckedEuclid as _, CheckedMul as _};
use sha2::{Digest as _, Sha256};

use crate::authenticode::algorithms::DigestAlgorithm;
use crate::authenticode::certificates::LONGEST_MODULUS;
use crate::authenticode::trust_memory::{CheckIdentity, TrustMemory};

const SHORTEST_PADDED_BLOCK: usize = 11;
const LEAST_PADDING: usize = 8;
const BLOCK_TYPE_ONE: u8 = 0x01;
const PADDING: u8 = 0xff;
const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const SMALLEST_EXPONENT: u8 = 3;
const LONGEST_EXPONENT: usize = 4;

const SHA1_IDENTIFIER: [u8; 9] = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
const MD5_IDENTIFIER: [u8; 12] = [
    0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05, 0x00,
];
const SHA256_IDENTIFIER: [u8; 13] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
];
const SHA384_IDENTIFIER: [u8; 13] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
];
const SHA512_IDENTIFIER: [u8; 13] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
];

pub struct PublicKey<'k> {
    pub modulus: &'k [u8],
    pub exponent: &'k [u8],
}

pub fn signature_verifies(
    key: &PublicKey<'_>,
    signature: &[u8],
    algorithm: DigestAlgorithm,
    digest: &[u8],
    work: &WorkMeter,
    memory: &TrustMemory,
) -> Result<bool, InputError> {
    let modulus = without_leading_zeros(key.modulus);
    let signature = without_leading_zeros(signature);
    let exponent = without_leading_zeros(key.exponent);
    if !within_the_widest_key(modulus, exponent) {
        return Ok(false);
    }
    if modulus.len().abs_diff(signature.len()) > 1 || modulus.is_empty() {
        return Ok(false);
    }
    if exponent.len() < 2
        && exponent
            .first()
            .is_none_or(|byte| *byte < SMALLEST_EXPONENT)
    {
        return Ok(false);
    }
    if signature.len() > modulus.len() || (signature.len() == modulus.len() && signature >= modulus)
    {
        return Ok(false);
    }
    let check = check_identity(
        [identifier(algorithm), modulus, exponent, signature, digest],
        work,
    )?;
    if let Some(verified) = memory.remembered(check) {
        return Ok(verified);
    }
    let Some(recovered) = raised_modulo(signature, exponent, modulus, work)? else {
        return Ok(false);
    };
    let recovered = if recovered.bits() == 0 {
        Vec::new()
    } else {
        recovered.to_bytes_be()
    };
    let verified = padded_payload(&recovered, modulus.len())
        .is_some_and(|payload| digest_info_holds(payload, algorithm, digest));
    memory.remember(check, verified);
    Ok(verified)
}

fn check_identity(fields: [&[u8]; 5], work: &WorkMeter) -> Result<CheckIdentity, InputError> {
    work.charge_setup_within_the_budget(SetupWork::Certificate(
        CertificateWork::CheckRemembered {
            bytes: fields.iter().map(|field| field.len()).sum(),
        },
    ))?;
    let mut identity = Sha256::new();
    for field in fields {
        identity.update(u64::try_from(field.len()).unwrap_or(u64::MAX).to_be_bytes());
        identity.update(field);
    }
    Ok(CheckIdentity(identity.finalize().into()))
}

const fn identifier(algorithm: DigestAlgorithm) -> &'static [u8] {
    match algorithm {
        DigestAlgorithm::Sha1 => &SHA1_IDENTIFIER,
        DigestAlgorithm::Md5 => &MD5_IDENTIFIER,
        DigestAlgorithm::Sha256 => &SHA256_IDENTIFIER,
        DigestAlgorithm::Sha384 => &SHA384_IDENTIFIER,
        DigestAlgorithm::Sha512 => &SHA512_IDENTIFIER,
    }
}

fn within_the_widest_key(modulus: &[u8], exponent: &[u8]) -> bool {
    u64::try_from(modulus.len()).is_ok_and(|length| length < LONGEST_MODULUS)
        && exponent.len() <= LONGEST_EXPONENT
}

fn raised_modulo(
    base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
    work: &WorkMeter,
) -> Result<Option<BigUint>, InputError> {
    let modulus_bytes = modulus.len();
    let base = BigUint::from_bytes_be(base);
    let exponent = BigUint::from_bytes_be(exponent);
    let modulus = BigUint::from_bytes_be(modulus);
    let multiplied = |power: &BigUint, by: &BigUint| -> Result<Option<BigUint>, InputError> {
        work.charge_setup_within_the_budget(SetupWork::Certificate(
            CertificateWork::MultipliedModulo { modulus_bytes },
        ))?;
        Ok(power
            .checked_mul(by)
            .and_then(|product| product.checked_rem_euclid(&modulus)))
    };
    let mut power = base.clone();
    for bit in (0..exponent.bits().saturating_sub(1)).rev() {
        let Some(squared) = multiplied(&power, &power)? else {
            return Ok(None);
        };
        power = squared;
        if exponent.bit(bit) {
            let Some(raised) = multiplied(&power, &base)? else {
                return Ok(None);
            };
            power = raised;
        }
    }
    Ok(Some(power))
}

fn padded_payload(recovered: &[u8], key_length: usize) -> Option<&[u8]> {
    if key_length < SHORTEST_PADDED_BLOCK {
        return None;
    }
    let block = if key_length == recovered.len() {
        let (first, rest) = recovered.split_first()?;
        if *first != 0 {
            return None;
        }
        rest
    } else {
        recovered
    };
    if key_length != block.len().checked_add(1)? {
        return None;
    }
    let (block_type, padded) = block.split_first()?;
    if *block_type != BLOCK_TYPE_ONE {
        return None;
    }
    let padding = padded.iter().position(|byte| *byte != PADDING)?;
    if padded.get(padding) != Some(&0) || padding < LEAST_PADDING {
        return None;
    }
    padded.get(padding.checked_add(1)?..)
}

fn digest_info_holds(payload: &[u8], algorithm: DigestAlgorithm, digest: &[u8]) -> bool {
    let digest_length = algorithm.length();
    if payload.len() <= digest_length {
        return false;
    }
    let length_byte = |at: usize| payload.get(at).map(|byte| usize::from(*byte));
    if payload.first() != Some(&SEQUENCE)
        || length_byte(1) != payload.len().checked_sub(2)
        || payload.get(2) != Some(&SEQUENCE)
    {
        return false;
    }
    let Some(identifier_length) = length_byte(3) else {
        return false;
    };
    let Some(after_identifier) = 4usize.checked_add(identifier_length) else {
        return false;
    };
    if payload.get(4..after_identifier) != Some(identifier(algorithm)) {
        return false;
    }
    payload.get(after_identifier) == Some(&OCTET_STRING)
        && length_byte(after_identifier.saturating_add(1)) == Some(digest_length)
        && payload.get(after_identifier.saturating_add(2)..) == Some(digest)
}

fn without_leading_zeros(number: &[u8]) -> &[u8] {
    let first_significant = number
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(number.len());
    number.get(first_significant..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use debar_matching::WorkMeter;

    use super::{PublicKey, check_identity, signature_verifies};
    use crate::authenticode::algorithms::DigestAlgorithm;
    use crate::authenticode::trust_memory::TrustMemory;

    fn work_to_verify(modulus_bytes: usize, exponent: &[u8]) -> u64 {
        let mut modulus = vec![0xff; modulus_bytes];
        if let Some(last) = modulus.last_mut() {
            *last = 0xfd;
        }
        let signature = vec![0x01; modulus_bytes];
        let work = WorkMeter::unlimited();
        let verified = signature_verifies(
            &PublicKey {
                modulus: &modulus,
                exponent,
            },
            &signature,
            DigestAlgorithm::Sha256,
            &[0; 32],
            &work,
            &TrustMemory::bounded_by(None),
        )
        .unwrap();
        assert!(!verified);
        work.spent()
    }

    #[test]
    fn a_key_past_4096_bits_or_a_32_bit_exponent_is_refused_before_any_arithmetic() {
        assert!(
            work_to_verify(512, &[0x01, 0x00, 0x01]) > 0,
            "a 4096-bit key is worked through"
        );
        assert!(
            work_to_verify(512, &[0xff, 0xff, 0xff, 0xff]) > 0,
            "a 32-bit exponent is worked through"
        );
        assert_eq!(
            work_to_verify(513, &[0x01, 0x00, 0x01]),
            0,
            "a 4104-bit key"
        );
        assert_eq!(
            work_to_verify(512, &[0x01, 0x00, 0x00, 0x00, 0x01]),
            0,
            "a 33-bit exponent"
        );
    }

    const DIGEST: [u8; 32] = [7; 32];
    const MODULUS: [u8; 64] = [
        0xb4, 0xf6, 0x1a, 0x49, 0xcc, 0x35, 0x0c, 0x15, 0xb3, 0x58, 0x25, 0xb4, 0x83, 0xf9, 0xb1,
        0x89, 0x89, 0x36, 0x73, 0xf0, 0x8d, 0xe1, 0x69, 0x96, 0xad, 0x76, 0x31, 0xb2, 0x87, 0xa7,
        0xd1, 0xf8, 0x06, 0xe1, 0x8a, 0x22, 0x94, 0x72, 0x5e, 0x03, 0x8d, 0x6b, 0x50, 0x4a, 0x09,
        0xd7, 0x72, 0xdb, 0xd0, 0x0b, 0xc8, 0x03, 0xb4, 0x00, 0x9d, 0x20, 0xa3, 0xe2, 0x7b, 0xb7,
        0x98, 0x29, 0x3e, 0x23,
    ];
    const SIGNATURE_OF_THE_DIGEST: [u8; 64] = [
        0x69, 0xd7, 0xc3, 0x15, 0x2c, 0x45, 0x06, 0x6a, 0x37, 0x9c, 0x20, 0x9d, 0xca, 0x78, 0xb8,
        0x16, 0xc8, 0xe5, 0x98, 0xfd, 0x75, 0x33, 0x10, 0x5a, 0xbf, 0x8e, 0x54, 0x47, 0xb1, 0xf5,
        0x7b, 0x1b, 0xdc, 0xee, 0x4d, 0xd0, 0x56, 0x47, 0xd1, 0xab, 0x69, 0xcc, 0x8e, 0x1c, 0x8c,
        0x2e, 0x13, 0xcc, 0xb2, 0xdd, 0x8b, 0xce, 0x2f, 0xf9, 0x07, 0x33, 0xc9, 0x23, 0x66, 0xb7,
        0xc6, 0x81, 0x41, 0x70,
    ];

    #[test]
    fn a_byte_moved_from_one_field_to_the_next_makes_another_check() {
        let identity =
            |fields: [&[u8]; 5]| check_identity(fields, &WorkMeter::unlimited()).unwrap();
        let bytes = [7; 10];
        let split_at = |ends: [usize; 4]| {
            let [first, second, third, fourth] = ends;
            identity([
                &bytes[..first],
                &bytes[first..second],
                &bytes[second..third],
                &bytes[third..fourth],
                &bytes[fourth..],
            ])
        };
        let ends = [2, 4, 6, 8];
        for moved in 0..ends.len() {
            let mut others = ends;
            others[moved] += 1;
            assert_ne!(split_at(ends), split_at(others), "field {moved}");
        }
    }

    #[test]
    fn a_check_remembered_answers_no_check_that_differs_in_anything() {
        let memory = TrustMemory::bounded_by(None);
        let verifies =
            |modulus: &[u8], exponent: &[u8], signature: &[u8], algorithm, digest: &[u8]| {
                signature_verifies(
                    &PublicKey { modulus, exponent },
                    signature,
                    algorithm,
                    digest,
                    &WorkMeter::unlimited(),
                    &memory,
                )
                .unwrap()
            };
        let (exponent, sha256) = (&[0x01, 0x00, 0x01], DigestAlgorithm::Sha256);
        let mut other_modulus = MODULUS;
        other_modulus[32] ^= 1;
        let mut other_signature = SIGNATURE_OF_THE_DIGEST;
        other_signature[32] ^= 1;
        for _ in 0..2 {
            assert!(verifies(
                &MODULUS,
                exponent,
                &SIGNATURE_OF_THE_DIGEST,
                sha256,
                &DIGEST
            ));
            for (modulus, exponent, signature, algorithm, digest, other) in [
                (
                    &other_modulus,
                    exponent,
                    &SIGNATURE_OF_THE_DIGEST,
                    sha256,
                    &DIGEST,
                    "modulus",
                ),
                (
                    &MODULUS,
                    &[0x01, 0x00, 0x03],
                    &SIGNATURE_OF_THE_DIGEST,
                    sha256,
                    &DIGEST,
                    "exponent",
                ),
                (
                    &MODULUS,
                    exponent,
                    &other_signature,
                    sha256,
                    &DIGEST,
                    "signature",
                ),
                (
                    &MODULUS,
                    exponent,
                    &SIGNATURE_OF_THE_DIGEST,
                    DigestAlgorithm::Sha512,
                    &DIGEST,
                    "algorithm",
                ),
                (
                    &MODULUS,
                    exponent,
                    &SIGNATURE_OF_THE_DIGEST,
                    sha256,
                    &[8; 32],
                    "digest",
                ),
            ] {
                assert!(
                    !verifies(modulus, exponent, signature, algorithm, digest),
                    "another {other}"
                );
            }
        }
    }
}
