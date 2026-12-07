use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, Unread};

const SEQUENCE: u8 = 0x30;
const OBJECT_ID: u8 = 0x06;
const NULL: u8 = 0x05;

pub const RSA_ENCRYPTION: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
const SHA1_WITH_RSA: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1d];
const MD2_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x02];
const MD5_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x04];
const SHA1_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05];
const SHA256_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const SHA384_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c];
const SHA512_WITH_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d];
const MD5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

#[expect(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureAlgorithm {
    Sha1WithRsa,
    Md5WithRsa,
    BareRsa,
    Md2WithRsa,
    Sha256WithRsa,
    Sha384WithRsa,
    Sha512WithRsa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha1,
    Md5,
    Sha256,
    Sha384,
    Sha512,
}

const SIGNATURE_ALGORITHMS: [(&[u8], SignatureAlgorithm); 8] = [
    (SHA1_WITH_RSA, SignatureAlgorithm::Sha1WithRsa),
    (SHA1_WITH_RSA_ENCRYPTION, SignatureAlgorithm::Sha1WithRsa),
    (MD5_WITH_RSA_ENCRYPTION, SignatureAlgorithm::Md5WithRsa),
    (&RSA_ENCRYPTION, SignatureAlgorithm::BareRsa),
    (MD2_WITH_RSA_ENCRYPTION, SignatureAlgorithm::Md2WithRsa),
    (
        SHA256_WITH_RSA_ENCRYPTION,
        SignatureAlgorithm::Sha256WithRsa,
    ),
    (
        SHA384_WITH_RSA_ENCRYPTION,
        SignatureAlgorithm::Sha384WithRsa,
    ),
    (
        SHA512_WITH_RSA_ENCRYPTION,
        SignatureAlgorithm::Sha512WithRsa,
    ),
];

const DIGEST_ALGORITHMS: [(&[u8], DigestAlgorithm); 10] = [
    (SHA1, DigestAlgorithm::Sha1),
    (SHA1_WITH_RSA_ENCRYPTION, DigestAlgorithm::Sha1),
    (MD5, DigestAlgorithm::Md5),
    (MD5_WITH_RSA_ENCRYPTION, DigestAlgorithm::Md5),
    (SHA256, DigestAlgorithm::Sha256),
    (SHA256_WITH_RSA_ENCRYPTION, DigestAlgorithm::Sha256),
    (SHA384, DigestAlgorithm::Sha384),
    (SHA384_WITH_RSA_ENCRYPTION, DigestAlgorithm::Sha384),
    (SHA512, DigestAlgorithm::Sha512),
    (SHA512_WITH_RSA_ENCRYPTION, DigestAlgorithm::Sha512),
];

pub fn signature_algorithm(
    encoded: &Encoded<'_>,
    cursor: &mut Cursor,
) -> Reading<SignatureAlgorithm> {
    let (_, read_as) = known_or_the_last(encoded, cursor, &SIGNATURE_ALGORITHMS)?;
    Ok(read_as)
}

pub fn listed_digest_algorithm_if_known(
    encoded: &Encoded<'_>,
    cursor: &mut Cursor,
) -> Reading<Option<DigestAlgorithm>> {
    let (known, _) = known_or_the_last(encoded, cursor, &DIGEST_ALGORITHMS)?;
    Ok(known)
}

pub fn known_digest_algorithm(
    encoded: &Encoded<'_>,
    cursor: &mut Cursor,
) -> Reading<DigestAlgorithm> {
    let mut parameters = algorithm_identifier(encoded, cursor)?;
    let identifier = encoded.expect(&mut parameters, OBJECT_ID)?;
    let written = encoded.bytes(identifier.contents.at, identifier.contents.length)?;
    let (_, algorithm) = DIGEST_ALGORITHMS
        .iter()
        .find(|(candidate, _)| *candidate == written.as_slice())
        .ok_or(Unread::Structure)?;
    nothing_but_an_optional_null(encoded, &mut parameters)?;
    Ok(*algorithm)
}

pub fn expect_algorithm(
    encoded: &Encoded<'_>,
    cursor: &mut Cursor,
    identifier: &[u8],
) -> Reading<()> {
    let mut parameters = algorithm_identifier(encoded, cursor)?;
    encoded.expect_exactly(&mut parameters, OBJECT_ID, identifier)?;
    nothing_but_an_optional_null(encoded, &mut parameters)
}

fn known_or_the_last<A: Copy>(
    encoded: &Encoded<'_>,
    cursor: &mut Cursor,
    known: &[(&[u8], A)],
) -> Reading<(Option<A>, A)> {
    let mut parameters = algorithm_identifier(encoded, cursor)?;
    let identifier = encoded.expect(&mut parameters, OBJECT_ID)?;
    if identifier.contents.length == 0 {
        return Err(Unread::Structure);
    }
    let length = identifier.contents.length;
    let written = if known
        .iter()
        .any(|(candidate, _)| u64::try_from(candidate.len()).ok() == Some(length))
    {
        Some(encoded.bytes(identifier.contents.at, length)?)
    } else {
        None
    };
    let found = written.and_then(|written| {
        known
            .iter()
            .find(|(candidate, _)| *candidate == written.as_slice())
            .map(|(_, algorithm)| *algorithm)
    });
    let (_, the_last) = known.last().ok_or(Unread::Structure)?;
    nothing_but_an_optional_null(encoded, &mut parameters)?;
    Ok((found, found.unwrap_or(*the_last)))
}

fn algorithm_identifier(encoded: &Encoded<'_>, cursor: &mut Cursor) -> Reading<Cursor> {
    let identifier = encoded.expect(cursor, SEQUENCE)?;
    Ok(Cursor::over(identifier.contents))
}

fn nothing_but_an_optional_null(encoded: &Encoded<'_>, parameters: &mut Cursor) -> Reading<()> {
    if !parameters.is_empty() {
        encoded.expect_exactly(parameters, NULL, &[])?;
    }
    if parameters.is_empty() {
        Ok(())
    } else {
        Err(Unread::Structure)
    }
}
