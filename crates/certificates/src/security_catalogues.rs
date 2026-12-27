use std::fmt;

use debar_image::{Digest, SecondsSinceTheEpoch};
use debar_matching::{
    BlockingRules, CertificateWork, EmbeddedCertificate, SetupWork, TrustingRules, WorkMeter,
};
use debar_platform::input::InputError;
use debar_platform::memory_bounds::ChargedRoom;

use crate::algorithms::{DigestAlgorithm, listed_digest_algorithm_if_known};
use crate::certificates::{ListedCertificate, next_certificate};
use crate::encoded_elements::{Cursor, Encoded, Reading, RoomToHold, Span, Unread};
use crate::held_certificates::{HeldCertificates, Holding};
use crate::signed_data::{SignedContent, SignedData, signed_data};
use crate::signer_info::{SignerJudgement, signer_verifies};
use crate::trust_memory::TrustMemory;
use crate::trust_store::TrustStore;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_ID: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const EXTENSIONS: u8 = 0xa0;
const CATALOGUE_LIST: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x01];
const MEMBER_KINDS: [[u8; 10]; 2] = [
    [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x02],
    [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0c, 0x01, 0x03],
];
const INDIRECT_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const PROGRAM_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
const CABINET_DATA: [u8; 10] = [0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x19];

#[derive(Clone, Copy)]
pub struct CatalogueRules<'r> {
    pub trusting: &'r TrustingRules,
    pub blocking: &'r BlockingRules,
    pub moment: SecondsSinceTheEpoch,
    pub work: &'r WorkMeter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogueDigests {
    pub programs: Vec<Digest>,
    pub cabinets: Vec<Digest>,
    pub not_read_from: Option<UnreadMember>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadMember {
    pub number: u64,
    pub because: MemberNotRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberNotRead {
    NeitherAProgramNorACabinet,
    DigestNeitherSha1NorSha256,
    Malformed,
}

impl fmt::Display for UnreadMember {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "entry {}, which ", self.number)?;
        formatter.write_str(match self.because {
            MemberNotRead::NeitherAProgramNorACabinet => "names neither a program nor a cabinet",
            MemberNotRead::DigestNeitherSha1NorSha256 => {
                "has a digest that is neither SHA-1 nor SHA-256"
            }
            MemberNotRead::Malformed => "is damaged",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueRefused {
    NotASecurityCatalogue,
    CertificateUnreadable,
    CertificateBlocked,
    SignerOutOfDate,
    SignerNotTrusted,
    SignatureInvalid,
    WorkSpent,
}

impl fmt::Display for CatalogueRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotASecurityCatalogue => "it is not a signed security catalogue, or is damaged",
            Self::CertificateUnreadable => "a certificate inside it cannot be read",
            Self::CertificateBlocked => "a certificate rule blocks a certificate inside it",
            Self::SignerOutOfDate => {
                "its signer's certificate has expired or is not valid yet, and no trusted time stamp stands for it"
            }
            Self::SignerNotTrusted => "no certificate rule trusts its signer to sign programs",
            Self::SignatureInvalid => "its signature does not hold for what it lists",
            Self::WorkSpent => "verifying it takes more work than is allowed",
        })
    }
}

impl From<InputError> for CatalogueRefused {
    fn from(error: InputError) -> Self {
        match error {
            InputError::WorkSpent => Self::WorkSpent,
            _ => Self::NotASecurityCatalogue,
        }
    }
}

struct RoomInTheCompile(TrustMemory);

impl RoomToHold for RoomInTheCompile {
    fn room_for(&self, bytes: u64) -> Option<ChargedRoom> {
        self.0.room_for(bytes)
    }
}

pub fn list_a_trusted_signer_signed<'c>(
    catalogue: &'c [u8],
    rules: CatalogueRules<'_>,
) -> Result<&'c [u8], CatalogueRefused> {
    let room = RoomInTheCompile(TrustMemory::bounded_by(None));
    let encoded = Encoded::holding_within(&catalogue, rules.work, &room);
    let signed = read_or(
        whole_catalogue(&encoded),
        CatalogueRefused::NotASecurityCatalogue,
    )?;
    let held = certificates_held(&catalogue, &encoded, &signed, rules, &room.0)?;
    let judgement = signer_judged(&encoded, &signed, &held, rules, &room.0);
    match read_or(judgement, CatalogueRefused::SignatureInvalid)? {
        SignerJudgement::Verified => {}
        SignerJudgement::OutOfDate => return Err(CatalogueRefused::SignerOutOfDate),
        SignerJudgement::NotVerified => return Err(CatalogueRefused::SignerNotTrusted),
    }
    usize::try_from(signed.content.at)
        .ok()
        .zip(usize::try_from(signed.content.end()).ok())
        .and_then(|(at, end)| catalogue.get(at..end))
        .ok_or(CatalogueRefused::NotASecurityCatalogue)
}

pub fn digests_listed_in(
    list: &[u8],
    work: &WorkMeter,
) -> Result<CatalogueDigests, CatalogueRefused> {
    let encoded = Encoded::new(&list, work);
    let members = read_or(
        members_of(&encoded),
        CatalogueRefused::NotASecurityCatalogue,
    )?;
    digests_of(&encoded, members)
}

fn read_or<T>(reading: Reading<T>, malformed: CatalogueRefused) -> Result<T, CatalogueRefused> {
    reading.map_err(|unread| match unread {
        Unread::Structure => malformed,
        Unread::Input(error) => error.into(),
    })
}

fn whole_catalogue(encoded: &Encoded<'_>) -> Reading<SignedData> {
    let whole = Span {
        at: 0,
        length: encoded.length(),
    };
    let signed = signed_data(encoded, whole, SignedContent::CertificateTrustList)?;
    if signed.after_the_signature.length == 0 {
        Ok(signed)
    } else {
        Err(Unread::Structure)
    }
}

fn certificates_held(
    catalogue: &&[u8],
    encoded: &Encoded<'_>,
    signed: &SignedData,
    rules: CatalogueRules<'_>,
    memory: &TrustMemory,
) -> Result<HeldCertificates, CatalogueRefused> {
    let mut held = HeldCertificates::default();
    let mut list = Cursor::over(signed.certificates);
    loop {
        match next_certificate(encoded, &mut list)? {
            ListedCertificate::Read { certificate, at } => {
                if blocked(&certificate.as_embedded(), rules)? {
                    return Err(CatalogueRefused::CertificateBlocked);
                }
                match held.hold(
                    &certificate,
                    (catalogue, at),
                    rules.trusting,
                    rules.work,
                    memory,
                )? {
                    Holding::Held => {}
                    Holding::NotHeldAsRead | Holding::NoRoom => {
                        return Err(CatalogueRefused::CertificateUnreadable);
                    }
                }
            }
            ListedCertificate::EveryOneRead => return Ok(held),
            ListedCertificate::ListUnreadable { .. } => {
                return Err(CatalogueRefused::CertificateUnreadable);
            }
        }
    }
}

fn blocked(
    certificate: &EmbeddedCertificate,
    rules: CatalogueRules<'_>,
) -> Result<bool, InputError> {
    rules
        .work
        .charge_setup_within_the_budget(SetupWork::Certificate(CertificateWork::Compared {
            pairs: rules.blocking.len(),
        }))?;
    Ok(rules.blocking.blocked_by(certificate).is_some())
}

fn signer_judged(
    encoded: &Encoded<'_>,
    signed: &SignedData,
    held: &HeldCertificates,
    rules: CatalogueRules<'_>,
    memory: &TrustMemory,
) -> Reading<SignerJudgement> {
    let store = TrustStore::built(
        rules.trusting,
        held.all(),
        encoded,
        signed.certificates,
        memory,
    )?;
    signer_verifies(encoded, encoded, signed, &store, Some(rules.moment))
}

fn members_of(encoded: &Encoded<'_>) -> Reading<Cursor> {
    let mut fields = Cursor::over(Span {
        at: 0,
        length: encoded.length(),
    });
    let list_kind = encoded.expect(&mut fields, SEQUENCE)?;
    let mut list_kind = Cursor::over(list_kind.contents);
    encoded.expect_exactly(&mut list_kind, OBJECT_ID, &CATALOGUE_LIST)?;
    nothing_left(list_kind)?;
    encoded.expect(&mut fields, OCTET_STRING)?;
    encoded.expect(&mut fields, UTC_TIME)?;
    let member_kind = encoded.expect(&mut fields, SEQUENCE)?;
    let mut member_kind = Cursor::over(member_kind.contents);
    let identifier = encoded.expect(&mut member_kind, OBJECT_ID)?.contents;
    let identifier = encoded.bytes(identifier.at, identifier.length)?;
    if !MEMBER_KINDS.iter().any(|kind| identifier == *kind) {
        return Err(Unread::Structure);
    }
    if !member_kind.is_empty() {
        encoded.expect_exactly(&mut member_kind, NULL, &[])?;
    }
    nothing_left(member_kind)?;
    let members = encoded.expect(&mut fields, SEQUENCE)?;
    if !fields.is_empty() {
        encoded.expect(&mut fields, EXTENSIONS)?;
    }
    nothing_left(fields)?;
    Ok(Cursor::over(members.contents))
}

const fn nothing_left(cursor: Cursor) -> Reading<()> {
    if cursor.is_empty() {
        Ok(())
    } else {
        Err(Unread::Structure)
    }
}

fn digests_of(
    encoded: &Encoded<'_>,
    mut members: Cursor,
) -> Result<CatalogueDigests, CatalogueRefused> {
    let mut digests = CatalogueDigests::default();
    let mut number = 0u64;
    while !members.is_empty() {
        number = number.saturating_add(1);
        match member_read(encoded, &mut members, &mut digests) {
            Ok(None) => {}
            Ok(Some(because)) => {
                digests.not_read_from = Some(UnreadMember { number, because });
                return Ok(digests);
            }
            Err(Unread::Structure) => {
                digests.not_read_from = Some(UnreadMember {
                    number,
                    because: MemberNotRead::Malformed,
                });
                return Ok(digests);
            }
            Err(Unread::Input(error)) => return Err(error.into()),
        }
    }
    Ok(digests)
}

fn member_read(
    encoded: &Encoded<'_>,
    members: &mut Cursor,
    digests: &mut CatalogueDigests,
) -> Reading<Option<MemberNotRead>> {
    let member = encoded.expect(members, SEQUENCE)?;
    let mut member = Cursor::over(member.contents);
    encoded.expect(&mut member, OCTET_STRING)?;
    let attributes = encoded.expect(&mut member, SET)?;
    nothing_left(member)?;
    let mut attributes = Cursor::over(attributes.contents);
    while !attributes.is_empty() {
        let attribute = encoded.expect(&mut attributes, SEQUENCE)?;
        let mut attribute = Cursor::over(attribute.contents);
        let identifier = encoded.expect(&mut attribute, OBJECT_ID)?.contents;
        if !is_exactly(encoded, identifier, &INDIRECT_DATA)? {
            continue;
        }
        let values = encoded.expect(&mut attribute, SET)?;
        nothing_left(attribute)?;
        let mut values = Cursor::over(values.contents);
        let value = encoded.expect(&mut values, SEQUENCE)?;
        nothing_left(values)?;
        if let Some(not_read) = indirect_data_read(encoded, value.contents, digests)? {
            return Ok(Some(not_read));
        }
    }
    Ok(None)
}

fn is_exactly(encoded: &Encoded<'_>, written: Span, expected: &[u8]) -> Reading<bool> {
    if usize::try_from(written.length).ok() != Some(expected.len()) {
        return Ok(false);
    }
    Ok(encoded.bytes(written.at, written.length)? == expected)
}

fn indirect_data_read(
    encoded: &Encoded<'_>,
    value: Span,
    digests: &mut CatalogueDigests,
) -> Reading<Option<MemberNotRead>> {
    let mut fields = Cursor::over(value);
    let described = encoded.expect(&mut fields, SEQUENCE)?;
    let digest_info = encoded.expect(&mut fields, SEQUENCE)?;
    nothing_left(fields)?;
    let mut described = Cursor::over(described.contents);
    let kind = encoded.expect(&mut described, OBJECT_ID)?.contents;
    let vouched_for = if is_exactly(encoded, kind, &PROGRAM_DATA)? {
        &mut digests.programs
    } else if is_exactly(encoded, kind, &CABINET_DATA)? {
        &mut digests.cabinets
    } else {
        return Ok(Some(MemberNotRead::NeitherAProgramNorACabinet));
    };
    let mut digest_info = Cursor::over(digest_info.contents);
    let algorithm = listed_digest_algorithm_if_known(encoded, &mut digest_info)?;
    let written = encoded.expect(&mut digest_info, OCTET_STRING)?.contents;
    nothing_left(digest_info)?;
    let digest = match algorithm {
        Some(DigestAlgorithm::Sha1) => Digest::Sha1(whole_digest(encoded, written)?),
        Some(DigestAlgorithm::Sha256) => Digest::Sha256(whole_digest(encoded, written)?),
        Some(DigestAlgorithm::Md5 | DigestAlgorithm::Sha384 | DigestAlgorithm::Sha512) | None => {
            return Ok(Some(MemberNotRead::DigestNeitherSha1NorSha256));
        }
    };
    vouched_for.push(digest);
    Ok(None)
}

fn whole_digest<const LENGTH: usize>(
    encoded: &Encoded<'_>,
    written: Span,
) -> Reading<[u8; LENGTH]> {
    encoded
        .bytes(written.at, written.length)?
        .try_into()
        .map_err(|_| Unread::Structure)
}
