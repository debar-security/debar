use std::mem::size_of;

use debar_image::SecondsSinceTheEpoch;
use debar_matching::{
    ByteWork, CertificateUses, CertificateWork, SetupWork, TrustingRule, TrustingRules, WorkMeter,
};
use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest as _, Sha256};

use crate::authenticode::algorithms::DigestAlgorithm;
use crate::authenticode::certificates::{
    CertificateOutcome, LONGEST_MODULUS, ReadCertificate, StatedAuthority, Validity,
    ValidityReadings, certificate,
};
use crate::authenticode::encoded_elements::{Cursor, Encoded, Reading, SHA1_LENGTH, Span, Unread};
use crate::authenticode::rsa::{PublicKey, signature_verifies};
use crate::authenticode::trust_memory::TrustMemory;
use crate::held_bytes::ChargedRoom;

const KEY_DIGEST_LENGTH: usize = 32;

struct SignedParts {
    algorithm: DigestAlgorithm,
    signature: Vec<u8>,
    digest: Vec<u8>,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    _room: ChargedRoom,
}
const SIGNATURE_LENGTHS: std::ops::RangeInclusive<usize> = 128..=513;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeldCertificate {
    at: u64,
    subject: [u8; SHA1_LENGTH],
    issuer: [u8; SHA1_LENGTH],
    serial: [u8; SHA1_LENGTH],
    key: [u8; KEY_DIGEST_LENGTH],
    validity: Validity,
    validity_as_written: Option<Validity>,
    uses: CertificateUses,
    stated_authority: StatedAuthority,
    digest_algorithm: Option<DigestAlgorithm>,
    trusting_rule: Option<u32>,
}

pub const HELD_CERTIFICATE_BYTES: usize = size_of::<HeldCertificate>();

impl HeldCertificate {
    pub fn of(
        read: &ReadCertificate,
        read_from: &dyn ObjectBytes,
        at: u64,
        rules: &TrustingRules,
        work: &WorkMeter,
    ) -> Result<Option<Self>, InputError> {
        let issuer = match Encoded::new(read_from, work).sha1_of(read.issuer_name) {
            Ok(issuer) => issuer,
            Err(Unread::Structure) => return Ok(None),
            Err(Unread::Input(error)) => return Err(error),
        };
        Ok(Some(Self {
            at,
            subject: read.subject,
            issuer,
            serial: read.serial,
            key: key_digest(&read.modulus, &read.exponent, work)?,
            validity: read.validity,
            validity_as_written: read.validity_as_written,
            uses: read.uses,
            stated_authority: read.stated_authority,
            digest_algorithm: read.digest_algorithm,
            trusting_rule: rules
                .newest_first()
                .position(|rule| rule_trusts(rule, read))
                .and_then(|position| u32::try_from(position).ok()),
        }))
    }

    pub fn could_sign_valid_at(
        &self,
        issuer: [u8; SHA1_LENGTH],
        serial: [u8; SHA1_LENGTH],
        moment: SecondsSinceTheEpoch,
    ) -> bool {
        self.issuer == issuer
            && self.serial == serial
            && self
                .validity_readings()
                .is_some_and(|validity| validity.holds_in_every_zone_at(moment))
    }

    fn validity_readings(&self) -> Option<ValidityReadings> {
        ValidityReadings::of(self.validity, self.validity_as_written)
    }

    fn describes(
        &self,
        read: &ReadCertificate,
        issuer: [u8; SHA1_LENGTH],
        work: &WorkMeter,
    ) -> Result<bool, InputError> {
        Ok(self.subject == read.subject
            && self.issuer == issuer
            && self.serial == read.serial
            && self.validity == read.validity
            && self.validity_as_written == read.validity_as_written
            && self.uses == read.uses
            && self.stated_authority == read.stated_authority
            && self.digest_algorithm == read.digest_algorithm
            && self.key == key_digest(&read.modulus, &read.exponent, work)?)
    }

    pub fn repeats(&self, earlier: &Self) -> bool {
        self.same_certificate_within(earlier, earlier.uses)
    }

    fn is_what_the_rule_names(&self, rule: &TrustingRule, key: [u8; KEY_DIGEST_LENGTH]) -> bool {
        self.carries_the_rules_subject_and_key(rule, key)
            && rule.serial.is_none_or(|serial| serial == self.serial)
    }

    fn carries_the_rules_subject_and_key(
        &self,
        rule: &TrustingRule,
        key: [u8; KEY_DIGEST_LENGTH],
    ) -> bool {
        self.subject == rule.subject && self.key == key
    }

    fn may_issue(&self, issued: &Self, vouched_for_by: VouchedForBy) -> bool {
        vouched_for_by.lets_issue(self.stated_authority)
            && issued_while_its_issuer_was_valid(
                self.validity_readings(),
                issued.validity_readings(),
            )
    }

    fn same_certificate_within(&self, held: &Self, uses: CertificateUses) -> bool {
        self.digest_algorithm == held.digest_algorithm
            && self.issuer == held.issuer
            && self.key == held.key
            && self.serial == held.serial
            && self.validity.within(held.validity)
            && self.uses.within(uses)
            && self.subject == held.subject
    }
}

fn rule_trusts(rule: &TrustingRule, read: &ReadCertificate) -> bool {
    read.digest_algorithm.is_some()
        && read.certificate_signing_alike_in_every_order
        && rule.serial.is_none_or(|serial| serial == read.serial)
        && within_the_rules_validity(rule, read.validity_readings())
        && read.uses.within(rule.uses)
        && rule.subject == read.subject
        && without_leading_zeros(&rule.modulus) == without_leading_zeros(&read.modulus)
        && without_leading_zeros(&rule.exponent.to_be_bytes())
            == without_leading_zeros(&read.exponent)
}

fn within_the_rules_validity(rule: &TrustingRule, validity: Option<ValidityReadings>) -> bool {
    validity.is_some_and(|validity| validity.starts_in_every_zone_no_earlier_than(rule.not_before))
}

fn issued_while_its_issuer_was_valid(
    issuers_validity: Option<ValidityReadings>,
    its_validity: Option<ValidityReadings>,
) -> bool {
    issuers_validity
        .zip(its_validity)
        .is_some_and(|(issuers, its)| issuers.holds_at_each_start_of(its))
}

fn key_digest(
    modulus: &[u8],
    exponent: &[u8],
    work: &WorkMeter,
) -> Result<[u8; KEY_DIGEST_LENGTH], InputError> {
    let modulus = without_leading_zeros(modulus);
    let exponent = without_leading_zeros(exponent);
    let digested = size_of::<u64>()
        .saturating_add(modulus.len())
        .saturating_add(exponent.len());
    work.charge_bytes_within_the_budget(
        ByteWork::Digested,
        u64::try_from(digested).unwrap_or(u64::MAX),
    )?;
    let mut digest = Sha256::new();
    digest.update(
        u64::try_from(modulus.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    digest.update(modulus);
    digest.update(exponent);
    Ok(digest.finalize().into())
}

pub fn without_leading_zeros(number: &[u8]) -> &[u8] {
    let first_significant = number
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(number.len());
    number.get(first_significant..).unwrap_or_default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    CodeSigning,
    TimeStamping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signer {
    pub validity: Option<ValidityReadings>,
}

#[derive(Debug, Clone)]
enum AuthorisedKey<'r> {
    OfItsRule(&'r TrustingRule),
    SignedIntoItsCertificate { modulus: Vec<u8>, exponent: Vec<u8> },
}

impl AuthorisedKey<'_> {
    fn verifies(
        &self,
        signature: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        work: &WorkMeter,
        memory: &TrustMemory,
    ) -> Reading<bool> {
        Ok(match self {
            Self::OfItsRule(rule) => signature_verifies(
                &PublicKey {
                    modulus: &rule.modulus,
                    exponent: &rule.exponent.to_be_bytes(),
                },
                signature,
                algorithm,
                digest,
                work,
                memory,
            )?,
            Self::SignedIntoItsCertificate { modulus, exponent } => signature_verifies(
                &PublicKey { modulus, exponent },
                signature,
                algorithm,
                digest,
                work,
                memory,
            )?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VouchedForBy {
    ItsOwnExtensionsAlone,
    TheRuleThatNamesIt,
}

impl VouchedForBy {
    const fn lets_issue(self, stated: StatedAuthority) -> bool {
        match (self, stated) {
            (_, StatedAuthority::Named) | (Self::TheRuleThatNamesIt, StatedAuthority::Unstated) => {
                true
            }
            (Self::ItsOwnExtensionsAlone, StatedAuthority::Unstated)
            | (_, StatedAuthority::Denied) => false,
        }
    }
}

struct WithoutItsIssuer {
    index: usize,
    entries_asked: usize,
}

impl WithoutItsIssuer {
    const fn not_yet_asked_for(index: usize) -> Self {
        Self {
            index,
            entries_asked: 0,
        }
    }
}

#[derive(Debug, Clone)]
enum Entry<'r> {
    Rule {
        rule: &'r TrustingRule,
        key_where_its_subject_is_embedded: Option<[u8; KEY_DIGEST_LENGTH]>,
    },
    Held {
        index: usize,
        uses: CertificateUses,
        key: AuthorisedKey<'r>,
    },
}

impl Entry<'_> {
    const fn uses(&self) -> CertificateUses {
        match self {
            Self::Rule { rule, .. } => rule.uses,
            Self::Held { uses, .. } => *uses,
        }
    }
}

pub struct TrustStore<'r, 'h, 'e> {
    back_to_front: Vec<Entry<'r>>,
    held: &'h [HeldCertificate],
    encoded: &'h Encoded<'e>,
    certificates: Span,
    memory: &'h TrustMemory,
}

impl<'r, 'h, 'e> TrustStore<'r, 'h, 'e> {
    pub fn bookkeeping_bytes(rules: usize, held: usize) -> u64 {
        let entries = rules
            .saturating_add(held)
            .saturating_mul(size_of::<Entry<'_>>());
        let remaining = held.saturating_mul(size_of::<WithoutItsIssuer>());
        let longest_key = usize::try_from(LONGEST_MODULUS)
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        let keys = held.saturating_mul(longest_key);
        u64::try_from(entries.saturating_add(remaining).saturating_add(keys)).unwrap_or(u64::MAX)
    }

    pub fn built(
        rules: &'r TrustingRules,
        held: &'h [HeldCertificate],
        encoded: &'h Encoded<'e>,
        certificates: Span,
        memory: &'h TrustMemory,
    ) -> Reading<Self> {
        let mut store = Self {
            back_to_front: Vec::with_capacity(rules.len().saturating_add(held.len())),
            held,
            encoded,
            certificates,
            memory,
        };
        store.charge_comparisons(rules.len().saturating_mul(held.len()))?;
        for rule in rules.newest_first() {
            let key_where_its_subject_is_embedded = held
                .iter()
                .any(|certificate| certificate.subject == rule.subject)
                .then(|| key_digest(&rule.modulus, &rule.exponent.to_be_bytes(), encoded.work()))
                .transpose()?;
            store.back_to_front.push(Entry::Rule {
                rule,
                key_where_its_subject_is_embedded,
            });
        }
        let newest_first = (0..held.len()).rev();
        let mut remaining = Vec::with_capacity(held.len());
        for index in newest_first {
            let certificate = store.held_at(index)?;
            let trusting_rule = certificate
                .trusting_rule
                .and_then(|position| usize::try_from(position).ok())
                .and_then(|position| rules.newest_first().nth(position));
            match trusting_rule {
                Some(rule) => store.add(index, certificate.uses, AuthorisedKey::OfItsRule(rule))?,
                None => remaining.push(WithoutItsIssuer::not_yet_asked_for(index)),
            }
        }
        store.chain(remaining)?;
        Ok(store)
    }

    fn chain(&mut self, mut remaining: Vec<WithoutItsIssuer>) -> Reading<()> {
        let mut position = 0;
        while let Some(unplaced) = remaining.get_mut(position) {
            let index = unplaced.index;
            let certificate = self.held_at(index)?;
            if self.holds(certificate, certificate.uses)? {
                self.drop_from(&mut remaining, position)?;
                continue;
            }
            if let Some((parent, key)) = self.issuer_of(certificate, unplaced)? {
                let uses = CertificateUses {
                    code_signing: certificate.uses.code_signing && parent.code_signing,
                    time_stamping: certificate.uses.time_stamping && parent.time_stamping,
                    certificate_signing: certificate.uses.certificate_signing,
                };
                self.add(index, uses, key)?;
                self.drop_from(&mut remaining, position)?;
                position = 0;
                continue;
            }
            position = position.saturating_add(1);
        }
        Ok(())
    }

    fn drop_from(&self, remaining: &mut Vec<WithoutItsIssuer>, position: usize) -> Reading<()> {
        self.charge_comparisons(remaining.len())?;
        if position < remaining.len() {
            remaining.remove(position);
        }
        Ok(())
    }

    fn add(&mut self, index: usize, uses: CertificateUses, key: AuthorisedKey<'r>) -> Reading<()> {
        let certificate = self.held_at(index)?;
        if !self.holds(certificate, uses)? {
            self.back_to_front.push(Entry::Held { index, uses, key });
        }
        Ok(())
    }

    fn holds(&self, certificate: HeldCertificate, uses: CertificateUses) -> Reading<bool> {
        self.charge_comparisons(self.back_to_front.len())?;
        Ok(self.front_to_back().any(|entry| match entry {
            Entry::Rule { .. } => false,
            Entry::Held {
                index,
                uses: held_uses,
                ..
            } => self.held.get(*index).is_some_and(|held| {
                HeldCertificate {
                    uses,
                    ..certificate
                }
                .same_certificate_within(held, *held_uses)
            }),
        }))
    }

    fn issuer_of(
        &self,
        certificate: HeldCertificate,
        unplaced: &mut WithoutItsIssuer,
    ) -> Reading<Option<(CertificateUses, AuthorisedKey<'r>)>> {
        let not_yet_asked = self
            .back_to_front
            .len()
            .saturating_sub(unplaced.entries_asked);
        self.charge_comparisons(not_yet_asked)?;
        let mut child: Option<SignedParts> = None;
        let mut best: Option<(u8, CertificateUses)> = None;
        for entry in self.front_to_back().take(not_yet_asked) {
            let parent = entry.uses();
            if !parent.certificate_signing
                || self.subject_of(entry) != Some(certificate.issuer)
                || !self.may_issue(entry, certificate)?
            {
                continue;
            }
            if child.is_none() {
                let Some(signed_parts) = self.signed_parts_of(certificate)? else {
                    return Ok(None);
                };
                child = Some(signed_parts);
            }
            let Some(signed) = &child else {
                continue;
            };
            if !self.key_verifies(entry, &signed.signature, signed.algorithm, &signed.digest)? {
                continue;
            }
            let wanted = certificate.uses;
            if (!wanted.code_signing || parent.code_signing)
                && (!wanted.time_stamping || parent.time_stamping)
            {
                best = Some((u8::MAX, parent));
                break;
            }
            let score = u8::from(wanted.code_signing && parent.code_signing)
                .saturating_add(u8::from(wanted.time_stamping && parent.time_stamping));
            if score > best.map_or(0, |(best_score, _)| best_score) {
                best = Some((score, parent));
            }
        }
        unplaced.entries_asked = self.back_to_front.len();
        Ok(best.zip(child).map(|((_, uses), signed)| {
            (
                uses,
                AuthorisedKey::SignedIntoItsCertificate {
                    modulus: signed.modulus,
                    exponent: signed.exponent,
                },
            )
        }))
    }

    pub fn signer(
        &self,
        issuer: [u8; SHA1_LENGTH],
        serial: [u8; SHA1_LENGTH],
        signature: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
        purpose: Purpose,
    ) -> Reading<Option<Signer>> {
        if !SIGNATURE_LENGTHS.contains(&signature.len()) {
            return Ok(None);
        }
        self.charge_comparisons(self.back_to_front.len())?;
        for entry in self.front_to_back() {
            let uses = entry.uses();
            let allowed = match purpose {
                Purpose::CodeSigning => uses.code_signing,
                Purpose::TimeStamping => uses.time_stamping,
            };
            let Entry::Held { index, .. } = entry else {
                continue;
            };
            let held = self.held_at(*index)?;
            if !allowed || held.issuer != issuer || held.serial != serial {
                continue;
            }
            if self.key_verifies(entry, signature, algorithm, digest)? {
                return Ok(Some(Signer {
                    validity: held.validity_readings(),
                }));
            }
        }
        Ok(None)
    }

    fn front_to_back(&self) -> impl Iterator<Item = &Entry<'r>> {
        self.back_to_front.iter().rev()
    }

    fn may_issue(&self, entry: &Entry<'_>, certificate: HeldCertificate) -> Reading<bool> {
        Ok(match entry {
            Entry::Rule {
                rule,
                key_where_its_subject_is_embedded,
            } => {
                rule.uses.certificate_signing
                    && within_the_rules_validity(rule, certificate.validity_readings())
                    && match *key_where_its_subject_is_embedded {
                        Some(key) => {
                            self.vouches_beside_its_embedded_certificates(rule, key, certificate)?
                        }
                        None => true,
                    }
            }
            Entry::Held { index, .. } => self.held.get(*index).is_some_and(|held| {
                held.may_issue(&certificate, VouchedForBy::ItsOwnExtensionsAlone)
            }),
        })
    }

    fn vouches_beside_its_embedded_certificates(
        &self,
        rule: &TrustingRule,
        key: [u8; KEY_DIGEST_LENGTH],
        certificate: HeldCertificate,
    ) -> Reading<bool> {
        if certificate.carries_the_rules_subject_and_key(rule, key) {
            return Ok(true);
        }
        self.charge_comparisons(self.held.len())?;
        let mut named_by_the_rule = self
            .held
            .iter()
            .filter(|held| held.is_what_the_rule_names(rule, key))
            .peekable();
        Ok(named_by_the_rule.peek().is_none()
            || named_by_the_rule
                .any(|held| held.may_issue(&certificate, VouchedForBy::TheRuleThatNamesIt)))
    }

    fn subject_of(&self, entry: &Entry<'_>) -> Option<[u8; SHA1_LENGTH]> {
        match entry {
            Entry::Rule { rule, .. } => Some(rule.subject),
            Entry::Held { index, .. } => self.held.get(*index).map(|held| held.subject),
        }
    }

    fn key_verifies(
        &self,
        entry: &Entry<'_>,
        signature: &[u8],
        algorithm: DigestAlgorithm,
        digest: &[u8],
    ) -> Reading<bool> {
        let work = self.encoded.work();
        match entry {
            Entry::Rule { rule, .. } => AuthorisedKey::OfItsRule(rule).verifies(
                signature,
                algorithm,
                digest,
                work,
                self.memory,
            ),
            Entry::Held { key, .. } => {
                key.verifies(signature, algorithm, digest, work, self.memory)
            }
        }
    }

    fn signed_parts_of(&self, certificate: HeldCertificate) -> Reading<Option<SignedParts>> {
        let mut whole = Cursor {
            at: certificate.at,
            left: self.certificates.end().saturating_sub(certificate.at),
        };
        let element = self.encoded.next(&mut whole)?;
        let held = self.encoded.held(Span {
            at: certificate.at,
            length: element.contents.end().saturating_sub(certificate.at),
        })?;
        let signed = self.encoded.reading_only(&held);
        let read = read_at(&signed, certificate.at, element.contents.end())?;
        let issuer = signed.sha1_of(read.issuer_name)?;
        if !certificate.describes(&read, issuer, self.encoded.work())? {
            return Ok(None);
        }
        let Some(algorithm) = read.digest_algorithm else {
            return Ok(None);
        };
        let digest_length = u64::try_from(algorithm.length()).unwrap_or(u64::MAX);
        let parts_length = read.signature.length.saturating_add(digest_length);
        let Some(room) = self.encoded.room_for(parts_length) else {
            return Ok(None);
        };
        let signature = signed.bytes(read.signature.at, read.signature.length)?;
        let digest = signed.digest_of(algorithm, &[], &[read.to_be_signed])?;
        Ok(Some(SignedParts {
            algorithm,
            signature,
            digest: digest.as_slice().to_vec(),
            modulus: read.modulus,
            exponent: read.exponent,
            _room: room,
        }))
    }

    fn held_at(&self, index: usize) -> Reading<HeldCertificate> {
        self.held.get(index).copied().ok_or(Unread::Structure)
    }

    fn charge_comparisons(&self, pairs: usize) -> Reading<()> {
        self.encoded
            .work()
            .charge_setup_within_the_budget(SetupWork::Certificate(CertificateWork::Compared {
                pairs,
            }))?;
        Ok(())
    }
}

fn read_at(encoded: &Encoded<'_>, at: u64, end: u64) -> Reading<ReadCertificate> {
    let mut cursor = Cursor {
        at,
        left: end.saturating_sub(at),
    };
    match certificate(encoded, &mut cursor)? {
        CertificateOutcome::Read(read) => Ok(read),
        CertificateOutcome::Skipped => Err(Unread::Structure),
    }
}
