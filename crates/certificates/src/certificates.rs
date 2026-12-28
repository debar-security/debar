use debar_image::SecondsSinceTheEpoch;
use debar_matching::{CertificateUses, EmbeddedCertificate};
use debar_platform::input::InputError;

use crate::algorithms::{
    DigestAlgorithm, RSA_ENCRYPTION, SignatureAlgorithm, expect_algorithm, signature_algorithm,
};
use crate::encoded_elements::{Cursor, Element, Encoded, Reading, SHA1_LENGTH, Span, Unread};
use crate::validity_times::validity_time;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_ID: u8 = 0x06;
const BOOLEAN: u8 = 0x01;
const VERSION_FIELD: u8 = 0xa0;
const LAST_OPTIONAL_FIELD: u8 = 0xa3;
const EXTENSIONS_FIELD: u8 = 0xa3;
const VERSION_THREE: [u8; 1] = [2];
const SHORTEST_MODULUS: u64 = 1024 / 8;
pub const LONGEST_MODULUS: u64 = 4096 / 8 + 1;
const LONGEST_SIGNATURE: u64 = 513;
const EXTENSION_OBJECT_ID_LENGTH: u64 = 3;
const KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];
const EXTENDED_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x25];
const BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
const SHORTEST_KEY_USAGE: u64 = 4;
const LONGEST_KEY_USAGE: u64 = 5;
const MOST_UNUSED_BITS: u8 = 7;
const KEY_CERTIFICATE_SIGNING: u8 = 0x04;
const PURPOSE_PREFIX_LENGTH: u64 = 8;
const LONGER_PURPOSE_LENGTH: u64 = 10;
const CODE_SIGNING_PURPOSE: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
const TIME_STAMPING_PURPOSE: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

pub enum CertificateOutcome {
    Read(ReadCertificate),
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadCertificate {
    pub subject: [u8; SHA1_LENGTH],
    pub issuer_name: Span,
    pub serial: [u8; SHA1_LENGTH],
    pub modulus: Vec<u8>,
    pub exponent: Vec<u8>,
    pub validity: Validity,
    pub validity_as_written: Option<Validity>,
    pub uses: CertificateUses,
    pub certificate_signing_alike_in_every_order: bool,
    pub stated_authority: StatedAuthority,
    pub digest_algorithm: Option<DigestAlgorithm>,
    pub to_be_signed: Span,
    pub signature: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatedAuthority {
    Named,
    Unstated,
    Denied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    pub not_before: SecondsSinceTheEpoch,
    pub not_after: SecondsSinceTheEpoch,
}

impl Validity {
    pub fn holds_at(self, moment: SecondsSinceTheEpoch) -> bool {
        self.not_before <= moment && moment <= self.not_after
    }

    pub fn within(self, wider: Self) -> bool {
        self.not_before >= wider.not_before && self.not_after <= wider.not_after
    }

    fn while_both_hold(self, other: Self) -> Self {
        Self {
            not_before: self.not_before.max(other.not_before),
            not_after: self.not_after.min(other.not_after),
        }
    }
}

const SECONDS_THE_ZONE_LAST_TO_REACH_A_TIME_IS_BEHIND_UTC: i64 = 12 * 60 * 60;
const SECONDS_THE_ZONE_FIRST_TO_REACH_A_TIME_IS_AHEAD_OF_UTC: i64 = 14 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidityReadings {
    pub as_the_reference_reads_it: Validity,
    pub as_written: Validity,
}

impl ValidityReadings {
    pub fn of(as_the_reference_reads_it: Validity, as_written: Option<Validity>) -> Option<Self> {
        as_written.map(|as_written| Self {
            as_the_reference_reads_it,
            as_written,
        })
    }

    pub fn holds_at(self, moment: SecondsSinceTheEpoch) -> bool {
        self.as_the_reference_reads_it.holds_at(moment) && self.as_written.holds_at(moment)
    }

    pub fn while_both_hold(self, other: Self) -> Self {
        Self {
            as_the_reference_reads_it: self
                .as_the_reference_reads_it
                .while_both_hold(other.as_the_reference_reads_it),
            as_written: self.as_written.while_both_hold(other.as_written),
        }
    }

    pub fn holds_in_every_zone_at(self, moment: SecondsSinceTheEpoch) -> bool {
        [self.as_the_reference_reads_it, self.as_written]
            .into_iter()
            .all(|validity| {
                Validity {
                    not_before: reached_in_the_zone_last_to_reach(validity.not_before),
                    not_after: reached_in_the_zone_first_to_reach(validity.not_after),
                }
                .holds_at(moment)
            })
    }

    pub fn starts_in_every_zone_no_earlier_than(self, moment: SecondsSinceTheEpoch) -> bool {
        [self.as_the_reference_reads_it, self.as_written]
            .into_iter()
            .all(|validity| reached_in_the_zone_first_to_reach(validity.not_before) >= moment)
    }

    pub fn holds_at_each_start_of(self, issued: Self) -> bool {
        self.holds_at(issued.as_the_reference_reads_it.not_before)
            && self.holds_at(issued.as_written.not_before)
    }
}

fn reached_in_the_zone_last_to_reach(time: SecondsSinceTheEpoch) -> SecondsSinceTheEpoch {
    SecondsSinceTheEpoch(
        time.0
            .saturating_add(SECONDS_THE_ZONE_LAST_TO_REACH_A_TIME_IS_BEHIND_UTC),
    )
}

fn reached_in_the_zone_first_to_reach(time: SecondsSinceTheEpoch) -> SecondsSinceTheEpoch {
    SecondsSinceTheEpoch(
        time.0
            .saturating_sub(SECONDS_THE_ZONE_FIRST_TO_REACH_A_TIME_IS_AHEAD_OF_UTC),
    )
}

impl ReadCertificate {
    #[must_use]
    pub fn validity_readings(&self) -> Option<ValidityReadings> {
        ValidityReadings::of(self.validity, self.validity_as_written)
    }

    #[must_use]
    pub fn as_embedded(&self) -> EmbeddedCertificate {
        EmbeddedCertificate {
            subject: self.subject,
            serial: self.serial,
            modulus: self.modulus.clone(),
        }
    }
}

pub enum ListedCertificate {
    Read {
        certificate: ReadCertificate,
        at: u64,
    },
    EveryOneRead,
    ListUnreadable {
        at: u64,
    },
}

pub fn next_certificate(
    encoded: &Encoded<'_>,
    list: &mut Cursor,
) -> Result<ListedCertificate, InputError> {
    while !list.is_empty() {
        let at = list.at;
        match certificate(encoded, list) {
            Ok(CertificateOutcome::Read(certificate)) => {
                return Ok(ListedCertificate::Read { certificate, at });
            }
            Ok(CertificateOutcome::Skipped) => {}
            Err(Unread::Structure) => return Ok(ListedCertificate::ListUnreadable { at }),
            Err(Unread::Input(error)) => return Err(error),
        }
    }
    Ok(ListedCertificate::EveryOneRead)
}

pub fn certificate(encoded: &Encoded<'_>, list: &mut Cursor) -> Reading<CertificateOutcome> {
    let whole = encoded.expect(list, SEQUENCE)?;
    match certificate_within(encoded, whole) {
        Ok(read) => Ok(CertificateOutcome::Read(read)),
        Err(Unread::Structure) => Ok(CertificateOutcome::Skipped),
        Err(Unread::Input(error)) => Err(Unread::Input(error)),
    }
}

fn certificate_within(encoded: &Encoded<'_>, whole: Element) -> Reading<ReadCertificate> {
    let mut certificate = Cursor::over(whole.contents);
    let to_be_signed_at = certificate.at;
    let to_be_signed = encoded.expect(&mut certificate, SEQUENCE)?;
    let mut fields = Cursor::over(to_be_signed.contents);
    let first = encoded.next(&mut fields)?;
    let (version, serial) = match first.tag {
        VERSION_FIELD => {
            let mut version = Cursor::over(first.contents);
            encoded.expect_exactly(&mut version, INTEGER, &VERSION_THREE)?;
            if !version.is_empty() {
                return Err(Unread::Structure);
            }
            (Version::Three, encoded.expect(&mut fields, INTEGER)?)
        }
        INTEGER => (Version::One, first),
        _ => return Err(Unread::Structure),
    };
    let serial = encoded.sha1_of(serial.contents)?;
    let inner_algorithm = signature_algorithm(encoded, &mut fields)?;
    let issuer_name = encoded.expect(&mut fields, SEQUENCE)?.contents;
    let (validity, validity_as_written) = validity(encoded, &mut fields)?;
    let subject_name = encoded.expect(&mut fields, SEQUENCE)?;
    let subject = encoded.sha1_of(subject_name.contents)?;
    let (modulus, exponent) = rsa_key(encoded, &mut fields)?;
    if version == Version::One && !fields.is_empty() {
        return Err(Unread::Structure);
    }
    let Extensions {
        uses,
        certificate_signing_alike_in_every_order,
        stated_authority,
    } = match version {
        Version::One => Extensions {
            uses: CertificateUses {
                code_signing: false,
                time_stamping: true,
                certificate_signing: true,
            },
            certificate_signing_alike_in_every_order: true,
            stated_authority: StatedAuthority::Unstated,
        },
        Version::Three => optional_fields(encoded, &mut fields)?,
    };
    let outer_algorithm = signature_algorithm(encoded, &mut certificate)?;
    if inner_algorithm.as_the_reference_reads_it() != outer_algorithm.as_the_reference_reads_it() {
        return Err(Unread::Structure);
    }
    let digest_algorithm = match (inner_algorithm, outer_algorithm) {
        (SignatureAlgorithm::Unknown, _) | (_, SignatureAlgorithm::Unknown) => None,
        (known, _) => Some(known.digest().ok_or(Unread::Structure)?),
    };
    let signature = encoded.expect(&mut certificate, BIT_STRING)?;
    if signature.contents.length > LONGEST_SIGNATURE || !certificate.is_empty() {
        return Err(Unread::Structure);
    }
    Ok(ReadCertificate {
        subject,
        issuer_name,
        serial,
        modulus,
        exponent,
        validity,
        validity_as_written,
        uses,
        certificate_signing_alike_in_every_order,
        stated_authority,
        digest_algorithm,
        to_be_signed: Span {
            at: to_be_signed_at,
            length: to_be_signed.contents.end().saturating_sub(to_be_signed_at),
        },
        signature: signature.contents,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    One,
    Three,
}

fn validity(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<(Validity, Option<Validity>)> {
    let validity = encoded.expect(fields, SEQUENCE)?;
    let mut times = Cursor::over(validity.contents);
    let not_before = validity_time(encoded, &mut times)?;
    let not_after = validity_time(encoded, &mut times)?;
    if not_before.as_the_reference_reads_it >= not_after.as_the_reference_reads_it
        || !times.is_empty()
    {
        return Err(Unread::Structure);
    }
    let as_written = match (not_before.as_written, not_after.as_written) {
        (Some(not_before), Some(not_after)) if not_before < not_after => Some(Validity {
            not_before,
            not_after,
        }),
        _ => None,
    };
    Ok((
        Validity {
            not_before: not_before.as_the_reference_reads_it,
            not_after: not_after.as_the_reference_reads_it,
        },
        as_written,
    ))
}

fn rsa_key(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<(Vec<u8>, Vec<u8>)> {
    let key_information = encoded.expect(fields, SEQUENCE)?;
    let mut key_information = Cursor::over(key_information.contents);
    expect_algorithm(encoded, &mut key_information, &RSA_ENCRYPTION)?;
    let key_bits = encoded.expect(&mut key_information, BIT_STRING)?;
    if !key_information.is_empty() {
        return Err(Unread::Structure);
    }
    let unused_bits = encoded.bytes(key_bits.contents.at, 1)?;
    if unused_bits != [0] {
        return Err(Unread::Structure);
    }
    let mut key_bits = Cursor {
        at: key_bits.contents.at.saturating_add(1),
        left: key_bits.contents.length.saturating_sub(1),
    };
    let key = encoded.expect(&mut key_bits, SEQUENCE)?;
    if !key_bits.is_empty() {
        return Err(Unread::Structure);
    }
    let mut key = Cursor::over(key.contents);
    let modulus = encoded.expect(&mut key, INTEGER)?;
    if !(SHORTEST_MODULUS..=LONGEST_MODULUS).contains(&modulus.contents.length) {
        return Err(Unread::Structure);
    }
    let modulus_bytes = encoded.bytes(modulus.contents.at, modulus.contents.length)?;
    let exponent = encoded.expect(&mut key, INTEGER)?;
    if !key.is_empty()
        || exponent.contents.length < 1
        || exponent.contents.length > modulus.contents.length
    {
        return Err(Unread::Structure);
    }
    let exponent_bytes = encoded.bytes(exponent.contents.at, exponent.contents.length)?;
    Ok((modulus_bytes, exponent_bytes))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extensions {
    uses: CertificateUses,
    certificate_signing_alike_in_every_order: bool,
    stated_authority: StatedAuthority,
}

fn optional_fields(encoded: &Encoded<'_>, fields: &mut Cursor) -> Reading<Extensions> {
    let mut from_the_extensions = Extensions {
        uses: CertificateUses {
            code_signing: false,
            time_stamping: false,
            certificate_signing: false,
        },
        certificate_signing_alike_in_every_order: true,
        stated_authority: StatedAuthority::Denied,
    };
    let mut last_tag = VERSION_FIELD;
    while !fields.is_empty() {
        let field = encoded.next(fields)?;
        if field.tag <= last_tag || field.tag > LAST_OPTIONAL_FIELD {
            return Err(Unread::Structure);
        }
        last_tag = field.tag;
        if field.tag == EXTENSIONS_FIELD {
            let mut holder = Cursor::over(field.contents);
            let extensions = encoded.expect(&mut holder, SEQUENCE)?;
            if !holder.is_empty() {
                return if fields.is_empty() {
                    Ok(from_the_extensions)
                } else {
                    Err(Unread::Structure)
                };
            }
            from_the_extensions = extensions_with_the_last_deciding_certificate_signing(
                encoded,
                extensions.contents,
            )?;
        }
    }
    Ok(from_the_extensions)
}

fn extensions_with_the_last_deciding_certificate_signing(
    encoded: &Encoded<'_>,
    extensions: Span,
) -> Reading<Extensions> {
    let mut certificate_signing = false;
    let mut key_usage_seen = false;
    let mut basic_constraints_seen = false;
    let mut some_extension_allows_certificate_signing = false;
    let mut some_extension_refuses_certificate_signing = false;
    let mut purposes: Option<Purposes> = None;
    let mut extensions = Cursor::over(extensions);
    while !extensions.is_empty() {
        let extension = encoded.expect(&mut extensions, SEQUENCE)?;
        let mut extension = Cursor::over(extension.contents);
        let identifier = encoded.expect(&mut extension, OBJECT_ID)?;
        let mut value = encoded.next(&mut extension)?;
        if value.tag == BOOLEAN {
            if value.contents.length != 1 {
                return Err(Unread::Structure);
            }
            value = encoded.next(&mut extension)?;
        }
        if value.tag != OCTET_STRING || !extension.is_empty() {
            return Err(Unread::Structure);
        }
        if identifier.contents.length != EXTENSION_OBJECT_ID_LENGTH {
            continue;
        }
        let identifier = encoded.bytes(identifier.contents.at, EXTENSION_OBJECT_ID_LENGTH)?;
        if identifier == KEY_USAGE {
            key_usage_seen = true;
            certificate_signing = key_usage_allows_certificate_signing(encoded, value.contents)?;
            some_extension_allows_certificate_signing |= certificate_signing;
            some_extension_refuses_certificate_signing |= !certificate_signing;
        } else if identifier == EXTENDED_KEY_USAGE {
            let seen = extended_key_usage(encoded, value.contents)?;
            let before = purposes.unwrap_or_default();
            purposes = Some(Purposes {
                code_signing: before.code_signing || seen.code_signing,
                time_stamping: before.time_stamping || seen.time_stamping,
            });
        } else if identifier == BASIC_CONSTRAINTS {
            certificate_signing =
                basic_constraints_allow_certificate_signing(encoded, value.contents)?;
            basic_constraints_seen = true;
            some_extension_allows_certificate_signing |= certificate_signing;
            some_extension_refuses_certificate_signing |= !certificate_signing;
        }
    }
    let purposes = purposes.unwrap_or(Purposes {
        code_signing: true,
        time_stamping: true,
    });
    Ok(Extensions {
        uses: CertificateUses {
            code_signing: purposes.code_signing,
            time_stamping: purposes.time_stamping,
            certificate_signing: certificate_signing || !key_usage_seen,
        },
        certificate_signing_alike_in_every_order: !key_usage_seen
            || !some_extension_allows_certificate_signing
            || !some_extension_refuses_certificate_signing,
        stated_authority: if some_extension_refuses_certificate_signing {
            StatedAuthority::Denied
        } else if basic_constraints_seen {
            StatedAuthority::Named
        } else {
            StatedAuthority::Unstated
        },
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct Purposes {
    code_signing: bool,
    time_stamping: bool,
}

fn key_usage_allows_certificate_signing(encoded: &Encoded<'_>, value: Span) -> Reading<bool> {
    if !(SHORTEST_KEY_USAGE..=LONGEST_KEY_USAGE).contains(&value.length) {
        return Err(Unread::Structure);
    }
    let usage = encoded.bytes(value.at, value.length)?;
    let unused_bits = usage.get(2).copied().ok_or(Unread::Structure)?;
    let well_formed = usage.first() == Some(&BIT_STRING)
        && usage.get(1).map(|length| u64::from(*length)) == Some(value.length.saturating_sub(2))
        && unused_bits <= MOST_UNUSED_BITS;
    if !well_formed {
        return Err(Unread::Structure);
    }
    let mut first_byte = usage.get(3).copied().ok_or(Unread::Structure)?;
    if value.length == SHORTEST_KEY_USAGE {
        let unused_mask = 1u8
            .checked_shl(u32::from(unused_bits))
            .map_or(0, |bit| bit.wrapping_sub(1));
        first_byte &= !unused_mask;
    }
    Ok(first_byte & KEY_CERTIFICATE_SIGNING != 0)
}

fn extended_key_usage(encoded: &Encoded<'_>, value: Span) -> Reading<Purposes> {
    let mut value = Cursor::over(value);
    let listed = encoded.expect(&mut value, SEQUENCE)?;
    if !value.is_empty() {
        return Err(Unread::Structure);
    }
    let mut seen = Purposes::default();
    let mut listed = Cursor::over(listed.contents);
    while !listed.is_empty() {
        let purpose = encoded.expect(&mut listed, OBJECT_ID)?;
        if purpose.contents.length != PURPOSE_PREFIX_LENGTH
            && purpose.contents.length != LONGER_PURPOSE_LENGTH
        {
            continue;
        }
        let prefix = encoded.bytes(purpose.contents.at, PURPOSE_PREFIX_LENGTH)?;
        if prefix == CODE_SIGNING_PURPOSE {
            seen.code_signing = true;
        } else if prefix == TIME_STAMPING_PURPOSE {
            seen.time_stamping = true;
        }
    }
    Ok(seen)
}

fn basic_constraints_allow_certificate_signing(
    encoded: &Encoded<'_>,
    value: Span,
) -> Reading<bool> {
    let mut value = Cursor::over(value);
    let constraints = encoded.expect(&mut value, SEQUENCE)?;
    if constraints.contents.length == 0 {
        return Ok(false);
    }
    let mut constraints = Cursor::over(constraints.contents);
    let first = encoded.next(&mut constraints)?;
    match first.tag {
        BOOLEAN if first.contents.length == 1 => {
            let authority = encoded.bytes(first.contents.at, 1)?;
            Ok(authority != [0])
        }
        INTEGER => Ok(false),
        _ => Err(Unread::Structure),
    }
}

impl SignatureAlgorithm {
    const fn as_the_reference_reads_it(self) -> Self {
        match self {
            Self::Unknown => Self::Sha512WithRsa,
            known => known,
        }
    }

    pub const fn digest(self) -> Option<DigestAlgorithm> {
        match self {
            Self::Sha1WithRsa => Some(DigestAlgorithm::Sha1),
            Self::Md5WithRsa => Some(DigestAlgorithm::Md5),
            Self::Sha256WithRsa => Some(DigestAlgorithm::Sha256),
            Self::Sha384WithRsa => Some(DigestAlgorithm::Sha384),
            Self::Sha512WithRsa => Some(DigestAlgorithm::Sha512),
            Self::Md2WithRsa | Self::BareRsa | Self::Unknown => None,
        }
    }
}
