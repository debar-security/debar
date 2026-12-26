use base64ct::{Base64, Encoding as _};
use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use const_oid::ObjectIdentifier;
use der::{Decode as _, Encode as _};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha256, Sha512};
use x509_cert::Certificate;

use crate::certificate_dates::{DatabaseValidityMoment, OutOfDateCertificate};
use crate::detached_signature_file::DetachedSignatureFile;
use crate::header::level_of_signatures;
use crate::most_to_decode::{BeyondTheMost, MostToDecode, refuse_more_than};

const SIX_BIT_DIGITS: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";

const HEADER_KEY_MODULUS: &str = "a8f34c7b2bae902e1e608cfcec44c024375370c09cd460e1917a98546ddfc53a90c608bb48ba8cb7eed1ff342085ecdd1491428ca8a895972403a3db2a452dd80173bb07e1e23acbc84fab2e2586930f62909d56d2e25256c989d399fa722ab25ab628df79bcfce43b86a0e049263171352b75048f2d4778b69a5e574a6130ad";
const HEADER_KEY_EXPONENT: u32 = 100_001_027;
const MD5_LENGTH: usize = 16;

const INDEX_KEY_MODULUS: &str = "57d749b7e7d61160421a14aeadb263bbaec4422cabda76e94db3fa98cd63bfe32a54c72b3026f2356dfa9543f9020219cbdcbdae9e642c4441c23a2523cf4fa6d444722ec227b89e04dad097c38eeef93b588baabecc6fc20199fea6ea47a66c736d4fec15b5a8d4411e1ae838e2a0a55b7398f4d48b346a7d747134c62bfdf95a4bce381fa151a2118b6788ccb3289512a6c8b3a84d640e0fca01d0f4611d7dd1a47452027ddecfc1572d08370e63c51d9bd4773153ce7ad95c4ffb2f4a1147e35304f827f34a4d5ef388bab077f7cae0b2fbbbfea09936b656b4c0c7c4e9907c6c6d392e01b047746d2b8694bede7a5e0861f8d95ef844a29b71e7f8b8f0c9";
const INDEX_KEY_EXPONENT: u32 = 100_002_049;
const INDEX_ENCODED_LENGTH: usize = 256;
const INDEX_MASKED_LENGTH: usize = 223;
const INDEX_TRAILER: u8 = 0xbc;
const INDEX_SALT_LENGTH: usize = 32;
const INDEX_SALT_PREFIX: [u8; 8] = [0; 8];

const DETACHED_SIGNATURE_LEVEL: u32 = 230;
const DETACHED_FORMAT_LINE: &str = "#clamsign";
const DETACHED_FORMAT_VERSION: &str = "1.0";
const DETACHED_SIGNATURE_FORMAT: &str = "pkcs7-pem";
const DEEPEST_CHAIN: usize = 8;
const MOST_MEMBERS_OF_A_SET: usize = 16;
const MOST_VALUES: usize = 2_048;
const TRUSTED_ROOT_FINGERPRINT: [u8; 32] = [
    0x6b, 0x3d, 0x4e, 0x1b, 0x5e, 0x26, 0x31, 0x8c, 0x0b, 0xb6, 0xa2, 0x2f, 0xb1, 0x20, 0x6d, 0x28,
    0x7f, 0xa3, 0xfb, 0x0c, 0x5f, 0xe3, 0x4e, 0xeb, 0xbf, 0x86, 0x13, 0x95, 0x4f, 0x8a, 0x64, 0xa7,
];

const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const DATA_CONTENT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const SHA256_ALGORITHM: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SHA256_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA512_WITH_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const SHA512_DIGEST_INFO: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];
const SHORTEST_PADDING: usize = 8;
const LARGEST_KEY_MODULUS_BITS: u64 = 8192;
const LARGEST_KEY_EXPONENT_BITS: u64 = 32;
const SMALLEST_KEY_EXPONENT: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetachedVerification {
    Verified,
    VerifiedByAnOutOfDateCertificate(OutOfDateCertificate),
    Invalid(DetachedSignatureInvalid),
    CannotVerify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetachedSignatureInvalid {
    DigestDiffers,
    SignatureDoesNotVerify,
    ChainDoesNotReachTheTrustedRoot,
    SignatureOrCertificateDateUnreadable,
    MoreMembersOfASetThan {
        most: usize,
    },
    MoreValuesThan {
        most: usize,
    },
    KeyBeyondTheLimits {
        largest_modulus_bits: u64,
        largest_exponent_bits: u64,
        smallest_exponent: u32,
    },
}

#[must_use]
pub fn six_bit_number(text: &[u8]) -> Option<BigUint> {
    let mut bytes = vec![0u8; text.len().checked_mul(6)?.div_ceil(8)];
    for (position, character) in text.iter().enumerate() {
        let digit = SIX_BIT_DIGITS.iter().position(|known| known == character)?;
        for bit in 0..6usize {
            if digit & (1 << bit) != 0 {
                let index = position.checked_mul(6)?.checked_add(bit)?;
                *bytes.get_mut(index / 8)? |= 1 << (index % 8);
            }
        }
    }
    Some(BigUint::from_bytes_le(&bytes))
}

fn modulus(hex: &str) -> BigUint {
    BigUint::parse_bytes(hex.as_bytes(), 16).unwrap_or_default()
}

#[must_use]
pub fn header_signature_holds(signature: &[u8], payload_md5: &[u8; MD5_LENGTH]) -> bool {
    let Some(value) = six_bit_number(signature) else {
        return false;
    };
    let opened = value.modpow(
        &BigUint::from(HEADER_KEY_EXPONENT),
        &modulus(HEADER_KEY_MODULUS),
    );
    let bytes = opened.to_bytes_be();
    if bytes.len() > MD5_LENGTH {
        return false;
    }
    let mut padded = [0u8; MD5_LENGTH];
    if let Some(tail) = padded.get_mut(MD5_LENGTH.saturating_sub(bytes.len())..) {
        tail.copy_from_slice(&bytes);
    }
    padded == *payload_md5
}

#[must_use]
pub fn index_signature_holds(signed_lines: &[&[u8]], signature: &[u8]) -> bool {
    let mut message = Sha256::new();
    for line in signed_lines {
        message.update(line);
        message.update(b"\n");
    }
    let message_hash: [u8; 32] = message.finalize().into();
    let Some(value) = six_bit_number(signature) else {
        return false;
    };
    let opened = value
        .modpow(
            &BigUint::from(INDEX_KEY_EXPONENT),
            &modulus(INDEX_KEY_MODULUS),
        )
        .to_bytes_be();
    if opened.len() > INDEX_ENCODED_LENGTH {
        return false;
    }
    let mut encoded = vec![0u8; INDEX_ENCODED_LENGTH.saturating_sub(opened.len())];
    encoded.extend_from_slice(&opened);
    if encoded.last() != Some(&INDEX_TRAILER) {
        return false;
    }
    let (Some(masked), Some(hash)) = (
        encoded.get(..INDEX_MASKED_LENGTH),
        encoded.get(INDEX_MASKED_LENGTH..INDEX_ENCODED_LENGTH.saturating_sub(1)),
    ) else {
        return false;
    };
    let mut mask = Vec::with_capacity(INDEX_MASKED_LENGTH.saturating_add(32));
    let mut counter = 0u32;
    while mask.len() < INDEX_MASKED_LENGTH {
        let mut block = Sha256::new();
        block.update(hash);
        block.update(counter.to_be_bytes());
        mask.extend_from_slice(&block.finalize());
        counter = counter.saturating_add(1);
    }
    let mut unmasked: Vec<u8> = masked
        .iter()
        .zip(&mask)
        .map(|(byte, key)| byte ^ key)
        .collect();
    if let Some(first) = unmasked.first_mut() {
        *first &= 0x7f;
    }
    let Some(separator) = unmasked.iter().position(|byte| *byte == 0x01) else {
        return false;
    };
    let salt = unmasked
        .get(separator.saturating_add(1)..)
        .unwrap_or_default();
    if salt.len() != INDEX_SALT_LENGTH {
        return false;
    }
    let mut expected = Sha256::new();
    expected.update(INDEX_SALT_PREFIX);
    expected.update(message_hash);
    expected.update(salt);
    expected.finalize().as_slice() == hash
}

#[must_use]
pub fn detached_signature_holds(
    container: &[u8],
    sign_file: DetachedSignatureFile<'_>,
    level: u32,
    moment: DatabaseValidityMoment,
) -> DetachedVerification {
    detached_signature_reaches(
        &TRUSTED_ROOT_FINGERPRINT,
        container,
        sign_file,
        level,
        moment,
    )
}

pub(crate) fn detached_signature_reaches(
    trusted_root: &[u8; 32],
    container: &[u8],
    sign_file: DetachedSignatureFile<'_>,
    level: u32,
    moment: DatabaseValidityMoment,
) -> DetachedVerification {
    let signed = match signed_data_for(level, sign_file) {
        Ok(Some(signed)) => signed,
        Ok(None) => return DetachedVerification::CannotVerify,
        Err(invalid) => return DetachedVerification::Invalid(invalid),
    };
    match verify_signed_data(&signed, container, trusted_root, moment) {
        Ok(None) => DetachedVerification::Verified,
        Ok(Some(certificate)) => {
            DetachedVerification::VerifiedByAnOutOfDateCertificate(certificate)
        }
        Err(invalid) => DetachedVerification::Invalid(invalid),
    }
}

#[must_use]
pub fn detached_signature_is_refused_unread(sign_file: DetachedSignatureFile<'_>) -> bool {
    signed_data_for(level_of_signatures(), sign_file).is_err()
}

fn signed_data_for(
    level: u32,
    sign_file: DetachedSignatureFile<'_>,
) -> Result<Option<SignedData>, DetachedSignatureInvalid> {
    let Ok(text) = std::str::from_utf8(sign_file.contents()) else {
        return Ok(None);
    };
    let mut lines = text.lines();
    let version = lines
        .next()
        .and_then(|first| first.strip_prefix(DETACHED_FORMAT_LINE))
        .and_then(|rest| rest.split_once('-'))
        .map(|(_, version)| version);
    if version != Some(DETACHED_FORMAT_VERSION) {
        return Ok(None);
    }
    for line in lines.map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.splitn(4, ':');
        let (Some(lowest), Some(highest), Some(format), Some(data)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Ok(None);
        };
        let Ok(lowest) = lowest.parse::<u32>() else {
            return Ok(None);
        };
        let highest = if highest.is_empty() {
            None
        } else {
            match highest.parse::<u32>() {
                Ok(highest) => Some(highest),
                Err(_) => return Ok(None),
            }
        };
        if lowest < DETACHED_SIGNATURE_LEVEL || format != DETACHED_SIGNATURE_FORMAT {
            return Ok(None);
        }
        if level < lowest || highest.is_some_and(|highest| level > highest) {
            continue;
        }
        return signed_data(data).map(Some);
    }
    Ok(None)
}

fn signed_data(base64: &str) -> Result<SignedData, DetachedSignatureInvalid> {
    let unreadable = DetachedSignatureInvalid::SignatureOrCertificateDateUnreadable;
    let signature = Base64::decode_vec(base64).map_err(|_| unreadable)?;
    let most = MostToDecode {
        members_of_a_set: MOST_MEMBERS_OF_A_SET,
        values: MOST_VALUES,
    };
    refuse_more_than(most, &signature).map_err(|beyond| match beyond {
        BeyondTheMost::Unreadable => unreadable,
        BeyondTheMost::MembersOfASet => DetachedSignatureInvalid::MoreMembersOfASetThan {
            most: MOST_MEMBERS_OF_A_SET,
        },
        BeyondTheMost::Values => DetachedSignatureInvalid::MoreValuesThan { most: MOST_VALUES },
    })?;
    let info = ContentInfo::from_der(&signature).map_err(|_| unreadable)?;
    if info.content_type != SIGNED_DATA {
        return Err(unreadable);
    }
    info.content
        .decode_as::<SignedData>()
        .map_err(|_| unreadable)
}

fn verify_signed_data(
    signed: &SignedData,
    container: &[u8],
    trusted_root: &[u8; 32],
    moment: DatabaseValidityMoment,
) -> Result<Option<OutOfDateCertificate>, DetachedSignatureInvalid> {
    let certificates: Vec<&Certificate> = signed
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(certificate) => Some(certificate),
            CertificateChoices::Other(_) => None,
        })
        .collect();
    if signed.signer_infos.0.is_empty() {
        return Err(DetachedSignatureInvalid::SignatureDoesNotVerify);
    }
    let container_digest = Sha256::digest(container);
    let mut first_out_of_date = None;
    for signer in signed.signer_infos.0.iter() {
        let out_of_date = verify_signer(
            signer,
            &certificates,
            &container_digest,
            trusted_root,
            moment,
        )?;
        first_out_of_date = first_out_of_date.or(out_of_date);
    }
    Ok(first_out_of_date)
}

fn verify_signer(
    signer_information: &SignerInfo,
    certificates: &[&Certificate],
    container_digest: &[u8],
    trusted_root: &[u8; 32],
    moment: DatabaseValidityMoment,
) -> Result<Option<OutOfDateCertificate>, DetachedSignatureInvalid> {
    if signer_information.digest_alg.oid != SHA256_ALGORITHM {
        return Err(DetachedSignatureInvalid::SignatureDoesNotVerify);
    }
    let SignerIdentifier::IssuerAndSerialNumber(identifier) = &signer_information.sid else {
        return Err(DetachedSignatureInvalid::ChainDoesNotReachTheTrustedRoot);
    };
    let signer_certificate = certificates
        .iter()
        .copied()
        .find(|certificate| {
            certificate.tbs_certificate.issuer == identifier.issuer
                && certificate.tbs_certificate.serial_number == identifier.serial_number
        })
        .ok_or(DetachedSignatureInvalid::ChainDoesNotReachTheTrustedRoot)?;
    let attributes = signer_information
        .signed_attrs
        .as_ref()
        .ok_or(DetachedSignatureInvalid::SignatureDoesNotVerify)?;
    let attribute = |oid: ObjectIdentifier| {
        attributes
            .iter()
            .find(|attribute| attribute.oid == oid)
            .and_then(|attribute| attribute.values.iter().next())
    };
    let digest = attribute(MESSAGE_DIGEST)
        .and_then(|value| value.decode_as::<der::asn1::OctetString>().ok())
        .ok_or(DetachedSignatureInvalid::DigestDiffers)?;
    if digest.as_bytes() != container_digest {
        return Err(DetachedSignatureInvalid::DigestDiffers);
    }
    let content_type = attribute(CONTENT_TYPE)
        .and_then(|value| value.decode_as::<ObjectIdentifier>().ok())
        .ok_or(DetachedSignatureInvalid::SignatureDoesNotVerify)?;
    if content_type != DATA_CONTENT {
        return Err(DetachedSignatureInvalid::SignatureDoesNotVerify);
    }
    let signed_attributes = attributes
        .to_der()
        .map_err(|_| DetachedSignatureInvalid::SignatureDoesNotVerify)?;
    if signer_information.signature_algorithm.oid != RSA_ENCRYPTION
        && signer_information.signature_algorithm.oid != SHA256_WITH_RSA
    {
        return Err(DetachedSignatureInvalid::SignatureDoesNotVerify);
    }
    let key = rsa_key(signer_certificate).map_err(|refused| match refused {
        KeyRefused::BeyondTheLimits => DetachedSignatureInvalid::KeyBeyondTheLimits {
            largest_modulus_bits: LARGEST_KEY_MODULUS_BITS,
            largest_exponent_bits: LARGEST_KEY_EXPONENT_BITS,
            smallest_exponent: SMALLEST_KEY_EXPONENT,
        },
        KeyRefused::Unreadable => DetachedSignatureInvalid::SignatureDoesNotVerify,
    })?;
    if !key.holds(
        signer_information.signature.as_bytes(),
        &SHA256_DIGEST_INFO,
        &Sha256::digest(&signed_attributes),
    ) {
        return Err(DetachedSignatureInvalid::SignatureDoesNotVerify);
    }
    let out_of_date =
        |certificate: &Certificate| OutOfDateCertificate::found_in(certificate, moment);
    let in_date = |certificate: &Certificate| out_of_date(certificate).is_none();
    if chain_to_the_trusted_root(signer_certificate, certificates, trusted_root, &in_date).is_some()
    {
        return Ok(None);
    }
    chain_to_the_trusted_root(signer_certificate, certificates, trusted_root, &|_| true)
        .map(|chain| chain.into_iter().find_map(out_of_date))
        .ok_or(DetachedSignatureInvalid::ChainDoesNotReachTheTrustedRoot)
}

fn chain_to_the_trusted_root<'c>(
    signer: &'c Certificate,
    certificates: &[&'c Certificate],
    trusted_root: &[u8; 32],
    may_stand_in_the_chain: &dyn Fn(&Certificate) -> bool,
) -> Option<Vec<&'c Certificate>> {
    let mut not_reached: Vec<&Certificate> = certificates
        .iter()
        .copied()
        .filter(|candidate| {
            !std::ptr::eq(*candidate, signer)
                && is_authority(candidate)
                && may_stand_in_the_chain(candidate)
        })
        .collect();
    let mut chains: Vec<Vec<&Certificate>> = Vec::new();
    if may_stand_in_the_chain(signer) {
        chains.push(vec![signer]);
    }
    for _ in 0..DEEPEST_CHAIN {
        let mut longer = Vec::new();
        for chain in chains {
            let last = *chain.last()?;
            if has_the_fingerprint(last, trusted_root) {
                return Some(chain);
            }
            let (issuers, others) = not_reached.into_iter().partition(|candidate| {
                candidate.tbs_certificate.subject == last.tbs_certificate.issuer
                    && certificate_signed_by(last, candidate)
            });
            not_reached = others;
            longer.extend(issuers.into_iter().map(|issuer| {
                let mut chain = chain.clone();
                chain.push(issuer);
                chain
            }));
        }
        chains = longer;
    }
    None
}

fn has_the_fingerprint(certificate: &Certificate, fingerprint: &[u8; 32]) -> bool {
    certificate
        .to_der()
        .is_ok_and(|encoded| Sha256::digest(&encoded).as_slice() == fingerprint)
}

fn is_authority(certificate: &Certificate) -> bool {
    certificate
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|extension| extension.extn_id == BASIC_CONSTRAINTS)
        .is_some_and(|extension| {
            let value = extension.extn_value.as_bytes();
            matches!(value, [0x30, _, 0x01, 0x01, flag, ..] if *flag != 0)
        })
}

fn certificate_signed_by(certificate: &Certificate, issuer: &Certificate) -> bool {
    let Ok(signed) = certificate.tbs_certificate.to_der() else {
        return false;
    };
    let Ok(key) = rsa_key(issuer) else {
        return false;
    };
    let Some(signature) = certificate.signature.as_bytes() else {
        return false;
    };
    let algorithm = certificate.signature_algorithm.oid;
    if algorithm == SHA512_WITH_RSA {
        key.holds(signature, &SHA512_DIGEST_INFO, &Sha512::digest(&signed))
    } else if algorithm == SHA256_WITH_RSA {
        key.holds(signature, &SHA256_DIGEST_INFO, &Sha256::digest(&signed))
    } else {
        false
    }
}

struct RsaKey {
    modulus: BigUint,
    exponent: BigUint,
    length: usize,
}

impl RsaKey {
    fn holds(&self, signature: &[u8], digest_info: &[u8], digest: &[u8]) -> bool {
        if signature.len() != self.length {
            return false;
        }
        let value = BigUint::from_bytes_be(signature);
        if value >= self.modulus {
            return false;
        }
        let opened = value.modpow(&self.exponent, &self.modulus).to_bytes_be();
        let mut encoded = vec![0u8; self.length.saturating_sub(opened.len())];
        encoded.extend_from_slice(&opened);
        let suffix_length = digest_info.len().saturating_add(digest.len());
        let padding_length = self.length.saturating_sub(suffix_length).saturating_sub(3);
        if padding_length < SHORTEST_PADDING || encoded.len() != self.length {
            return false;
        }
        let mut expected = vec![0x00, 0x01];
        expected.extend(std::iter::repeat_n(0xff, padding_length));
        expected.push(0x00);
        expected.extend_from_slice(digest_info);
        expected.extend_from_slice(digest);
        expected == encoded
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRefused {
    Unreadable,
    BeyondTheLimits,
}

fn rsa_key(certificate: &Certificate) -> Result<RsaKey, KeyRefused> {
    let public_key = &certificate.tbs_certificate.subject_public_key_info;
    if public_key.algorithm.oid != RSA_ENCRYPTION {
        return Err(KeyRefused::Unreadable);
    }
    let encoded = public_key
        .subject_public_key
        .as_bytes()
        .ok_or(KeyRefused::Unreadable)?;
    let (modulus, exponent) = rsa_public_key(encoded).ok_or(KeyRefused::Unreadable)?;
    RsaKey::within_limits(modulus, exponent)
}

impl RsaKey {
    fn within_limits(modulus: &[u8], exponent: &[u8]) -> Result<Self, KeyRefused> {
        let modulus = BigUint::from_bytes_be(modulus);
        let exponent = BigUint::from_bytes_be(exponent);
        if modulus.bits() > LARGEST_KEY_MODULUS_BITS
            || exponent.bits() > LARGEST_KEY_EXPONENT_BITS
            || exponent < BigUint::from(SMALLEST_KEY_EXPONENT)
        {
            return Err(KeyRefused::BeyondTheLimits);
        }
        let length =
            usize::try_from(modulus.bits().div_ceil(8)).map_err(|_| KeyRefused::Unreadable)?;
        Ok(Self {
            modulus,
            exponent,
            length,
        })
    }
}

fn der_element(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, rest) = bytes.split_first()?;
    if *found != tag {
        return None;
    }
    let (first, rest) = rest.split_first()?;
    let (length, rest) = if *first < 0x80 {
        (usize::from(*first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (digits, rest) = rest.split_at_checked(count)?;
        let length = digits.iter().try_fold(0usize, |length, digit| {
            length.checked_mul(256)?.checked_add(usize::from(*digit))
        })?;
        (length, rest)
    };
    rest.split_at_checked(length)
}

fn rsa_public_key(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (sequence, _) = der_element(bytes, 0x30)?;
    let (modulus, rest) = der_element(sequence, 0x02)?;
    let (exponent, _) = der_element(rest, 0x02)?;
    Some((modulus, exponent))
}

#[cfg(test)]
mod tests {
    use super::*;

    use cms::cert::OtherCertificateFormat;
    use cms::content_info::CmsVersion;
    use cms::signed_data::{CertificateSet, EncapsulatedContentInfo, SignerInfos};

    const AT_THE_EPOCH: DatabaseValidityMoment = DatabaseValidityMoment {
        seconds_since_the_epoch: 0,
    };

    fn signed_data_carrying(certificates: usize) -> SignedData {
        let carried: Vec<CertificateChoices> = (1..=certificates)
            .map(|number| {
                CertificateChoices::Other(OtherCertificateFormat {
                    other_cert_format: ObjectIdentifier::new_unwrap(&format!("1.2.3.{number}")),
                    other_cert: der::Any::new(der::Tag::Null, Vec::<u8>::new()).unwrap(),
                })
            })
            .collect();
        let certificates = CertificateSet(der::asn1::SetOfVec::try_from(carried).unwrap());
        SignedData {
            version: CmsVersion::V1,
            digest_algorithms: der::asn1::SetOfVec::new(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: DATA_CONTENT,
                econtent: None,
            },
            certificates: Some(certificates),
            crls: None,
            signer_infos: SignerInfos(der::asn1::SetOfVec::new()),
        }
    }

    fn refusal_of_a_signature_carrying(certificates: usize) -> DetachedVerification {
        let signed = signed_data_carrying(certificates).to_der().unwrap();
        let information = ContentInfo {
            content_type: SIGNED_DATA,
            content: der::Any::from_der(&signed).unwrap(),
        };
        let line = Base64::encode_string(&information.to_der().unwrap());
        let file = format!("#clamsign-1.0\n230::pkcs7-pem:{line}\n");
        detached_signature_holds(
            b"",
            DetachedSignatureFile::new("daily-1.cvd.sign", file.as_bytes()).unwrap(),
            DETACHED_SIGNATURE_LEVEL,
            AT_THE_EPOCH,
        )
    }

    #[test]
    fn a_signature_carrying_more_certificates_than_the_most_is_refused_before_any_is_read() {
        let most = MOST_MEMBERS_OF_A_SET;
        assert_eq!(
            refusal_of_a_signature_carrying(most.saturating_add(1)),
            DetachedVerification::Invalid(DetachedSignatureInvalid::MoreMembersOfASetThan { most })
        );
    }

    #[test]
    fn a_signature_carrying_the_most_certificates_goes_on_to_be_checked() {
        assert_eq!(
            refusal_of_a_signature_carrying(MOST_MEMBERS_OF_A_SET),
            DetachedVerification::Invalid(DetachedSignatureInvalid::SignatureDoesNotVerify)
        );
    }

    const LARGEST_MODULUS: [u8; 1024] = [0xff; 1024];
    const COMMON_EXPONENT: [u8; 3] = [0x01, 0x00, 0x01];

    #[test]
    fn a_key_as_large_as_the_signing_chain_s_is_used() {
        assert!(RsaKey::within_limits(&LARGEST_MODULUS, &COMMON_EXPONENT).is_ok());
    }

    #[test]
    fn a_key_beyond_the_limits_or_with_an_exponent_below_three_is_refused_before_any_verification()
    {
        let mut oversized_modulus = vec![0x01];
        oversized_modulus.extend_from_slice(&LARGEST_MODULUS);
        for (modulus, exponent) in [
            (oversized_modulus.as_slice(), COMMON_EXPONENT.as_slice()),
            (LARGEST_MODULUS.as_slice(), [0x01, 0, 0, 0, 0].as_slice()),
            (LARGEST_MODULUS.as_slice(), [0x01].as_slice()),
            (LARGEST_MODULUS.as_slice(), [0x02].as_slice()),
            (LARGEST_MODULUS.as_slice(), [].as_slice()),
        ] {
            assert_eq!(
                RsaKey::within_limits(modulus, exponent).err(),
                Some(KeyRefused::BeyondTheLimits),
                "{} modulus bytes, exponent {exponent:02x?}",
                modulus.len()
            );
        }
    }
}
