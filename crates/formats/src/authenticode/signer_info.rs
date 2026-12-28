use debar_image::SecondsSinceTheEpoch;

use crate::authenticode::algorithms::{
    DigestAlgorithm, RSA_ENCRYPTION, SignatureAlgorithm, expect_algorithm, known_digest_algorithm,
    signature_algorithm,
};
use crate::authenticode::encoded_elements::{
    Cursor, Element, Encoded, LONGEST_FIELD_READ, Reading, SHA1_LENGTH, Span, Unread,
};
use crate::authenticode::purposes::Purpose;
use crate::authenticode::signed_data::{INDIRECT_DATA, SignedData};
use crate::authenticode::trust_store::{HeldCertificate, Signer, TrustStore};
use crate::authenticode::validity_times::{SigningTime, signing_time};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OBJECT_ID: u8 = 0x06;
const CERTIFICATE_REVOCATION_LISTS: u8 = 0xa1;
const AUTHENTICATED_ATTRIBUTES: u8 = 0xa0;
const UNAUTHENTICATED_ATTRIBUTES: u8 = 0xa1;
const VERSION_ONE: [u8; 1] = [1];
const COUNTERSIGNATURE_VERSIONS: [u8; 2] = [0, 1];
const ATTRIBUTE_IDENTIFIER_LENGTH: u64 = 9;
const CONTENT_TYPE: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const SIGNING_TIME: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x05];
const COUNTERSIGNATURE: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x06];
const NESTED_SIGNATURE: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01];
const TIMESTAMP_TOKEN_ATTRIBUTE: [u8; 10] =
    [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01];
const PKCS7_DATA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const TIMESTAMP_TOKEN_CONTENT: [u8; 11] = [
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04,
];
const SET_OF: [u8; 1] = [SET];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerJudgement {
    Verified,
    NotVerified,
}

pub fn signer_verifies(
    encoded: &Encoded<'_>,
    content: &Encoded<'_>,
    signed_data: &SignedData,
    store: &TrustStore<'_, '_, '_>,
    moment: Option<SecondsSinceTheEpoch>,
) -> Reading<SignerJudgement> {
    let mut signer_info = signer_info_fields(encoded, signed_data.after_certificates)?;
    encoded.expect_exactly(&mut signer_info, INTEGER, &VERSION_ONE)?;
    let (issuer, serial) = issuer_and_serial_number(encoded, &mut signer_info)?;
    let algorithm = signed_data
        .known_digest_algorithm
        .ok_or(Unread::Structure)?;
    if known_digest_algorithm(encoded, &mut signer_info)? != algorithm {
        return Err(Unread::Structure);
    }
    let attributes_at = signer_info.at;
    let attributes = encoded.expect(&mut signer_info, AUTHENTICATED_ATTRIBUTES)?;
    if signer_info.is_empty() {
        return Err(Unread::Structure);
    }
    let held_attributes = encoded.held(whole_element(attributes_at, attributes))?;
    let in_the_attributes = encoded.reading_only(&held_attributes);
    let message_digest = signed_attributes(&in_the_attributes, attributes, algorithm)?;
    expect_algorithm(encoded, &mut signer_info, &RSA_ENCRYPTION)?;
    let encrypted_digest = encoded.expect(&mut signer_info, OCTET_STRING)?;
    if encrypted_digest.contents.length > LONGEST_FIELD_READ {
        return Err(Unread::Structure);
    }
    let content_digest = content.digest_of(algorithm, &[], &[signed_data.indirect_data])?;
    if in_the_attributes.bytes(message_digest.at, message_digest.length)?
        != content_digest.as_slice()
    {
        return Err(Unread::Structure);
    }
    let attributes_digest = in_the_attributes.digest_of(
        algorithm,
        &SET_OF,
        &[whole_after_its_tag(attributes_at, attributes)],
    )?;
    let encrypted = encoded.bytes(
        encrypted_digest.contents.at,
        encrypted_digest.contents.length,
    )?;
    let Some(signer) = store.signer(
        issuer,
        serial,
        &encrypted,
        algorithm,
        attributes_digest.as_slice(),
        Purpose::CodeSigning,
    )?
    else {
        return Ok(SignerJudgement::NotVerified);
    };
    let countersigned = if signer_info.is_empty() {
        false
    } else {
        let unauthenticated = encoded.expect(&mut signer_info, UNAUTHENTICATED_ATTRIBUTES)?;
        if !signer_info.is_empty() {
            return Err(Unread::Structure);
        }
        unauthenticated_attributes(encoded, unauthenticated.contents, &encrypted, signer, store)?
    };
    let in_date = countersigned
        || moment.is_some_and(|moment| {
            signer
                .validity
                .is_some_and(|validity| validity.holds_in_every_zone_at(moment))
        });
    Ok(if in_date {
        SignerJudgement::Verified
    } else {
        SignerJudgement::NotVerified
    })
}

const FIELDS_BEFORE_THE_UNAUTHENTICATED_ATTRIBUTES: usize = 4;

pub fn a_signer_could_be_in_date(
    encoded: &Encoded<'_>,
    signed_data: &SignedData,
    held: &[HeldCertificate],
    moment: Option<SecondsSinceTheEpoch>,
) -> Reading<bool> {
    let mut signer_info = signer_info_fields(encoded, signed_data.after_certificates)?;
    encoded.expect_exactly(&mut signer_info, INTEGER, &VERSION_ONE)?;
    let (issuer, serial) = issuer_and_serial_number(encoded, &mut signer_info)?;
    for _ in 0..FIELDS_BEFORE_THE_UNAUTHENTICATED_ATTRIBUTES {
        encoded.next(&mut signer_info)?;
    }
    let may_be_countersigned = if signer_info.is_empty() {
        false
    } else {
        let unauthenticated = encoded.expect(&mut signer_info, UNAUTHENTICATED_ATTRIBUTES)?;
        holds_a_countersignature(encoded, unauthenticated.contents)?
    };
    Ok(may_be_countersigned
        || moment.is_some_and(|moment| {
            held.iter()
                .any(|certificate| certificate.could_sign_valid_at(issuer, serial, moment))
        }))
}

fn holds_a_countersignature(encoded: &Encoded<'_>, attributes: Span) -> Reading<bool> {
    let mut attributes = Cursor::over(attributes);
    while !attributes.is_empty() {
        let attribute = encoded.expect(&mut attributes, SEQUENCE)?;
        let mut attribute = Cursor::over(attribute.contents);
        let identifier = encoded.expect(&mut attribute, OBJECT_ID)?;
        if identifier.contents.length == ATTRIBUTE_IDENTIFIER_LENGTH
            && encoded.bytes(identifier.contents.at, identifier.contents.length)?
                == COUNTERSIGNATURE
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn signer_info_fields(encoded: &Encoded<'_>, mut after_certificates: Cursor) -> Reading<Cursor> {
    let mut next = encoded.next(&mut after_certificates)?;
    if next.tag == CERTIFICATE_REVOCATION_LISTS {
        next = encoded.next(&mut after_certificates)?;
    }
    if next.tag != SET || !after_certificates.is_empty() {
        return Err(Unread::Structure);
    }
    let mut signer_infos = Cursor::over(next.contents);
    let signer_info = encoded.expect(&mut signer_infos, SEQUENCE)?;
    if !signer_infos.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(Cursor::over(signer_info.contents))
}

fn issuer_and_serial_number(
    encoded: &Encoded<'_>,
    fields: &mut Cursor,
) -> Reading<([u8; SHA1_LENGTH], [u8; SHA1_LENGTH])> {
    let identifier = encoded.expect(fields, SEQUENCE)?;
    let mut identifier = Cursor::over(identifier.contents);
    let issuer = encoded.expect(&mut identifier, SEQUENCE)?;
    let issuer = encoded.sha1_of(issuer.contents)?;
    let serial = encoded.expect(&mut identifier, INTEGER)?;
    let serial = encoded.sha1_of(serial.contents)?;
    if !identifier.is_empty() {
        return Err(Unread::Structure);
    }
    Ok((issuer, serial))
}

fn whole_element(at: u64, element: Element) -> Span {
    Span {
        at,
        length: element.contents.end().saturating_sub(at),
    }
}

fn whole_after_its_tag(at: u64, element: Element) -> Span {
    let start = at.saturating_add(1);
    Span {
        at: start,
        length: element.contents.end().saturating_sub(start),
    }
}

fn signed_attributes(
    encoded: &Encoded<'_>,
    attributes: Element,
    algorithm: DigestAlgorithm,
) -> Reading<Span> {
    let mut content_type_seen = false;
    let mut message_digest = None;
    let mut attributes = Cursor::over(attributes.contents);
    while !attributes.is_empty() {
        let Some((identifier, mut values)) = attribute(encoded, &mut attributes)? else {
            continue;
        };
        let content_type = identifier == CONTENT_TYPE;
        if !content_type && identifier != MESSAGE_DIGEST {
            continue;
        }
        values = only_value_set(encoded, &mut values)?;
        if content_type {
            if content_type_seen {
                return Err(Unread::Structure);
            }
            content_type_seen = true;
            encoded.expect_exactly(&mut values, OBJECT_ID, &INDIRECT_DATA)?;
        } else {
            if message_digest.is_some() {
                return Err(Unread::Structure);
            }
            let digest = encoded.expect(&mut values, OCTET_STRING)?;
            if usize::try_from(digest.contents.length).ok() != Some(algorithm.length()) {
                return Err(Unread::Structure);
            }
            message_digest = Some(digest.contents);
        }
        if !values.is_empty() {
            return Err(Unread::Structure);
        }
    }
    match message_digest {
        Some(message_digest) if content_type_seen => Ok(message_digest),
        _ => Err(Unread::Structure),
    }
}

fn attribute(encoded: &Encoded<'_>, attributes: &mut Cursor) -> Reading<Option<(Vec<u8>, Cursor)>> {
    let attribute = encoded.expect(attributes, SEQUENCE)?;
    let mut attribute = Cursor::over(attribute.contents);
    let identifier = encoded.expect(&mut attribute, OBJECT_ID)?;
    if identifier.contents.length != ATTRIBUTE_IDENTIFIER_LENGTH {
        return Ok(None);
    }
    let identifier = encoded.bytes(identifier.contents.at, identifier.contents.length)?;
    Ok(Some((identifier, attribute)))
}

fn only_value_set(encoded: &Encoded<'_>, attribute: &mut Cursor) -> Reading<Cursor> {
    let values = encoded.expect(attribute, SET)?;
    if !attribute.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(Cursor::over(values.contents))
}

fn unauthenticated_attributes(
    encoded: &Encoded<'_>,
    attributes: Span,
    encrypted_digest: &[u8],
    signer: Signer,
    store: &TrustStore<'_, '_, '_>,
) -> Reading<bool> {
    let mut countersigned = false;
    let mut nested_seen = false;
    let mut timestamp_token_seen = false;
    let mut attributes = Cursor::over(attributes);
    while !attributes.is_empty() {
        let attribute = encoded.expect(&mut attributes, SEQUENCE)?;
        let mut attribute = Cursor::over(attribute.contents);
        let identifier = encoded.expect(&mut attribute, OBJECT_ID)?;
        let length = usize::try_from(identifier.contents.length).unwrap_or(usize::MAX);
        if length != COUNTERSIGNATURE.len() && length != NESTED_SIGNATURE.len() {
            continue;
        }
        let identifier = encoded.bytes(identifier.contents.at, identifier.contents.length)?;
        let seen = if identifier == COUNTERSIGNATURE {
            &mut countersigned
        } else if identifier == NESTED_SIGNATURE {
            &mut nested_seen
        } else if identifier == TIMESTAMP_TOKEN_ATTRIBUTE {
            &mut timestamp_token_seen
        } else {
            continue;
        };
        let mut values = only_value_set(encoded, &mut attribute)?;
        if *seen {
            return Err(Unread::Structure);
        }
        if identifier == COUNTERSIGNATURE {
            countersignature(encoded, &mut values, encrypted_digest, signer, store)?;
            if !values.is_empty() {
                return Err(Unread::Structure);
            }
        }
        *seen = true;
    }
    Ok(countersigned)
}

fn countersignature(
    encoded: &Encoded<'_>,
    values: &mut Cursor,
    signed_message: &[u8],
    signer: Signer,
    store: &TrustStore<'_, '_, '_>,
) -> Reading<()> {
    let countersignature = encoded.expect(values, SEQUENCE)?;
    let mut fields = Cursor::over(countersignature.contents);
    let version = encoded.expect(&mut fields, INTEGER)?;
    if version.contents.length != 1
        || !COUNTERSIGNATURE_VERSIONS.contains(
            encoded
                .bytes(version.contents.at, 1)?
                .first()
                .ok_or(Unread::Structure)?,
        )
    {
        return Err(Unread::Structure);
    }
    let (issuer, serial) = issuer_and_serial_number(encoded, &mut fields)?;
    let algorithm = known_digest_algorithm(encoded, &mut fields)?;
    let message_digest = encoded.digest_of(algorithm, signed_message, &[])?;
    let attributes_at = fields.at;
    let attributes = encoded.expect(&mut fields, AUTHENTICATED_ATTRIBUTES)?;
    let held_attributes = encoded.held(whole_element(attributes_at, attributes))?;
    let countersigned = encoded.reading_only(&held_attributes);
    let signed_at = countersigned_attributes(
        &countersigned,
        attributes,
        algorithm,
        message_digest.as_slice(),
        signer,
    )?;
    let signature_algorithm = signature_algorithm(encoded, &mut fields)?;
    if signature_algorithm != SignatureAlgorithm::BareRsa
        && signature_algorithm.digest() != Some(algorithm)
    {
        return Err(Unread::Structure);
    }
    let encrypted_digest = encoded.expect(&mut fields, OCTET_STRING)?;
    if encrypted_digest.contents.length > LONGEST_FIELD_READ || !fields.is_empty() {
        return Err(Unread::Structure);
    }
    let attributes_digest = countersigned.digest_of(
        algorithm,
        &SET_OF,
        &[whole_after_its_tag(attributes_at, attributes)],
    )?;
    let encrypted = encoded.bytes(
        encrypted_digest.contents.at,
        encrypted_digest.contents.length,
    )?;
    match store.signer(
        issuer,
        serial,
        &encrypted,
        algorithm,
        attributes_digest.as_slice(),
        Purpose::TimeStamping,
    )? {
        Some(stamper)
            if stamper
                .validity
                .is_some_and(|validity| signed_at.falls_within(validity)) =>
        {
            Ok(())
        }
        Some(_) | None => Err(Unread::Structure),
    }
}

fn countersigned_attributes(
    encoded: &Encoded<'_>,
    attributes: Element,
    algorithm: DigestAlgorithm,
    message_digest: &[u8],
    signer: Signer,
) -> Reading<SigningTime> {
    let mut content_type_seen = false;
    let mut message_digest_seen = false;
    let mut signed_at_once = None;
    let mut attributes = Cursor::over(attributes.contents);
    while !attributes.is_empty() {
        let Some((identifier, mut values)) = attribute(encoded, &mut attributes)? else {
            continue;
        };
        let seen = if identifier == CONTENT_TYPE {
            &mut content_type_seen
        } else if identifier == MESSAGE_DIGEST {
            &mut message_digest_seen
        } else if identifier == SIGNING_TIME {
            if signed_at_once.is_some() {
                return Err(Unread::Structure);
            }
            let mut values = only_value_set(encoded, &mut values)?;
            let signed_at = signing_time(encoded, &mut values)?;
            let within_the_signers_validity = signer
                .validity
                .is_some_and(|validity| signed_at.falls_within(validity));
            if !within_the_signers_validity || !values.is_empty() {
                return Err(Unread::Structure);
            }
            signed_at_once = Some(signed_at);
            continue;
        } else {
            continue;
        };
        if *seen {
            return Err(Unread::Structure);
        }
        *seen = true;
        let mut values = only_value_set(encoded, &mut values)?;
        if identifier == CONTENT_TYPE {
            let mut as_data = values;
            match encoded.expect_exactly(&mut as_data, OBJECT_ID, &PKCS7_DATA) {
                Ok(()) => values = as_data,
                Err(Unread::Structure) => {
                    encoded.expect_exactly(&mut values, OBJECT_ID, &TIMESTAMP_TOKEN_CONTENT)?;
                }
                Err(Unread::Input(error)) => return Err(Unread::Input(error)),
            }
        } else if identifier == MESSAGE_DIGEST {
            let digest = encoded.expect(&mut values, OCTET_STRING)?;
            if usize::try_from(digest.contents.length).ok() != Some(algorithm.length())
                || encoded.bytes(digest.contents.at, digest.contents.length)? != message_digest
            {
                return Err(Unread::Structure);
            }
        }
        if !values.is_empty() {
            return Err(Unread::Structure);
        }
    }
    match signed_at_once {
        Some(signed_at) if content_type_seen && message_digest_seen => Ok(signed_at),
        Some(_) | None => Err(Unread::Structure),
    }
}
