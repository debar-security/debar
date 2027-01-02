use std::mem::size_of;

use debar_image::SecondsSinceTheEpoch;
use debar_matching::{
    ByteWork, CertificateUses, CertificateWork, SetupWork, TrustingRule, TrustingRules, WorkMeter,
};
use debar_platform::input::{InputError, ObjectBytes};
use sha2::{Digest as _, Sha256};

use crate::algorithms::DigestAlgorithm;
use crate::certificates::{
    CertificateOutcome, LONGEST_MODULUS, ReadCertificate, StatedAuthority, Validity,
    ValidityReadings, certificate,
};
use crate::encoded_elements::{Cursor, Encoded, Reading, SHA1_LENGTH, Span, Unread};
use crate::purposes::{Grant, PossibleGrants, Purpose, TrustedPurposes};
use crate::rsa::{PublicKey, signature_verifies};
use crate::trust_memory::TrustMemory;
use debar_platform::memory_bounds::ChargedRoom;

const KEY_DIGEST_LENGTH: usize = 32;

struct SignedParts {
    under_a_known_algorithm: Option<SignedDigest>,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
    _room: ChargedRoom,
}

struct SignedDigest {
    algorithm: DigestAlgorithm,
    signature: Vec<u8>,
    digest: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignedBy {
    ThisKey,
    AnotherKey,
    AnUnknownAlgorithm,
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
    covering_rule: Option<u32>,
    trusted_directly: bool,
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
            covering_rule: rules
                .newest_first()
                .position(|rule| rule_covers(rule, read))
                .and_then(|position| u32::try_from(position).ok()),
            trusted_directly: rules.newest_first().any(|rule| rule_trusts(rule, read)),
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
    rule_covers(rule, read)
        && read.digest_algorithm.is_some()
        && read.certificate_signing_alike_in_every_order
        && within_the_rules_validity(rule, read.validity_readings())
}

fn rule_covers(rule: &TrustingRule, read: &ReadCertificate) -> bool {
    rule.serial.is_none_or(|serial| serial == read.serial)
        && read.validity.not_before >= rule.not_before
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

#[derive(Debug, Clone, Copy)]
struct StoredRule<'r> {
    rule: &'r TrustingRule,
    key_where_its_subject_is_embedded: Option<[u8; KEY_DIGEST_LENGTH]>,
}

#[derive(Debug, Clone, Default)]
struct Standing<'r> {
    possible: PossibleGrants,
    trusted: TrustedPurposes,
    key: Option<AuthorisedKey<'r>>,
}

struct GrantMade {
    by: usize,
    grant: Grant,
}

struct Awaiting {
    index: usize,
    asked: usize,
}

impl Awaiting {
    const fn an_issuer_of(index: usize) -> Self {
        Self { index, asked: 0 }
    }
}

const DIFFERENT_GRANTS: usize = 3;

pub struct TrustStore<'r, 'h, 'e> {
    rules: Vec<StoredRule<'r>>,
    held: &'h [HeldCertificate],
    standings: Vec<Standing<'r>>,
    encoded: &'h Encoded<'e>,
    certificates: Span,
    memory: &'h TrustMemory,
}

impl<'r, 'h, 'e> TrustStore<'r, 'h, 'e> {
    #[must_use]
    pub fn bookkeeping_bytes(rules: usize, held: usize) -> u64 {
        let longest_key = usize::try_from(LONGEST_MODULUS)
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        let for_each_certificate = size_of::<Standing<'_>>()
            .saturating_add(longest_key)
            .saturating_add(size_of::<Awaiting>())
            .saturating_add(size_of::<GrantMade>().saturating_mul(DIFFERENT_GRANTS));
        let bytes = rules
            .saturating_mul(size_of::<StoredRule<'_>>())
            .saturating_add(held.saturating_mul(for_each_certificate));
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    pub fn built(
        rules: &'r TrustingRules,
        held: &'h [HeldCertificate],
        encoded: &'h Encoded<'e>,
        certificates: Span,
        memory: &'h TrustMemory,
    ) -> Reading<Self> {
        let mut store = Self {
            rules: Vec::with_capacity(rules.len()),
            held,
            standings: vec![Standing::default(); held.len()],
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
            store.rules.push(StoredRule {
                rule,
                key_where_its_subject_is_embedded,
            });
        }
        store.find_every_possible_grant()?;
        store.trust_what_every_possible_grant_allows()?;
        Ok(store)
    }

    fn find_every_possible_grant(&mut self) -> Reading<()> {
        let mut made = Vec::with_capacity(self.held.len().saturating_mul(DIFFERENT_GRANTS));
        let mut awaiting = Vec::with_capacity(self.held.len());
        for index in 0..self.held.len() {
            let certificate = self.held_at(index)?;
            let Some(wanted) = Grant::of(certificate.uses) else {
                continue;
            };
            let covering_rule = certificate
                .covering_rule
                .and_then(|position| usize::try_from(position).ok())
                .and_then(|position| self.rules.get(position))
                .map(|stored| stored.rule);
            if let Some(rule) = covering_rule {
                self.may_be_granted(index, wanted, &mut made)?;
                self.standing_at(index)?.key = Some(AuthorisedKey::OfItsRule(rule));
            } else if !self.settled_by_a_rule(index, wanted, &mut made)? {
                awaiting.push(Awaiting::an_issuer_of(index));
            }
        }
        let mut heard = usize::MAX;
        while heard != made.len() {
            heard = made.len();
            for certificate in &mut awaiting {
                self.ask_for_possible_grants(certificate, &mut made)?;
            }
        }
        Ok(())
    }

    fn settled_by_a_rule(
        &mut self,
        index: usize,
        wanted: Grant,
        made: &mut Vec<GrantMade>,
    ) -> Reading<bool> {
        self.charge_comparisons(self.rules.len().saturating_mul(2))?;
        let certificate = self.held_at(index)?;
        let mut parts = None;
        for asked_for_every_use in [true, false] {
            for position in 0..self.rules.len() {
                let Some(rule) = self.rules.get(position).map(|stored| stored.rule) else {
                    continue;
                };
                let grant = Grant::of(rule.uses).and_then(|allowed| wanted.within(allowed));
                let Some(grant) = grant.filter(|grant| {
                    rule.uses.certificate_signing
                        && rule.subject == certificate.issuer
                        && (*grant == wanted) == asked_for_every_use
                }) else {
                    continue;
                };
                match self.signed_by(index, &AuthorisedKey::OfItsRule(rule), &mut parts)? {
                    SignedBy::ThisKey => {
                        self.may_be_granted(index, grant, made)?;
                        if asked_for_every_use {
                            return Ok(true);
                        }
                    }
                    SignedBy::AnUnknownAlgorithm => {
                        self.may_be_granted_any_part_of(index, wanted, made)?;
                    }
                    SignedBy::AnotherKey => {}
                }
            }
        }
        Ok(false)
    }

    fn ask_for_possible_grants(
        &mut self,
        awaiting: &mut Awaiting,
        made: &mut Vec<GrantMade>,
    ) -> Reading<()> {
        let index = awaiting.index;
        let certificate = self.held_at(index)?;
        let Some(wanted) = Grant::of(certificate.uses) else {
            return Ok(());
        };
        let newest = made.len();
        self.charge_comparisons(newest.saturating_sub(awaiting.asked).saturating_add(1))?;
        let mut parts = None;
        for position in std::mem::replace(&mut awaiting.asked, newest)..newest {
            let Some(&GrantMade { by, grant }) = made.get(position) else {
                continue;
            };
            let Some(grant) = grant.within(wanted) else {
                continue;
            };
            if self.held_at(by)?.subject != certificate.issuer
                || self.standing_at(index)?.possible.includes(grant)
            {
                continue;
            }
            match self.signed_by_the_embedded(index, by, &mut parts)? {
                SignedBy::ThisKey => self.may_be_granted(index, grant, made)?,
                SignedBy::AnUnknownAlgorithm => {
                    self.may_be_granted_any_part_of(index, wanted, made)?;
                }
                SignedBy::AnotherKey => {}
            }
        }
        Ok(())
    }

    fn may_be_granted_any_part_of(
        &mut self,
        index: usize,
        wanted: Grant,
        made: &mut Vec<GrantMade>,
    ) -> Reading<()> {
        for grant in [Grant::CodeSigning, Grant::TimeStamping, Grant::Both] {
            if grant.within(wanted) == Some(grant) {
                self.may_be_granted(index, grant, made)?;
            }
        }
        Ok(())
    }

    fn may_be_granted(
        &mut self,
        index: usize,
        grant: Grant,
        made: &mut Vec<GrantMade>,
    ) -> Reading<()> {
        let signs_certificates = self.held_at(index)?.uses.certificate_signing;
        let possible = &mut self.standing_at(index)?.possible;
        if !possible.includes(grant) {
            possible.include(grant);
            if signs_certificates {
                made.push(GrantMade { by: index, grant });
            }
        }
        Ok(())
    }

    fn trust_what_every_possible_grant_allows(&mut self) -> Reading<()> {
        let mut trusted = Vec::with_capacity(self.held.len().saturating_mul(DIFFERENT_GRANTS));
        let mut awaiting = Vec::with_capacity(self.held.len());
        for index in 0..self.held.len() {
            let certificate = self.held_at(index)?;
            if certificate.trusted_directly {
                self.trust(index, TrustedPurposes::of(certificate.uses), &mut trusted)?;
            } else {
                self.trust_what_the_rules_sign(index, &mut trusted)?;
                awaiting.push(Awaiting::an_issuer_of(index));
            }
        }
        let mut heard = usize::MAX;
        while heard != trusted.len() {
            heard = trusted.len();
            for certificate in &mut awaiting {
                self.trust_what_the_embedded_sign(certificate, &mut trusted)?;
            }
        }
        Ok(())
    }

    fn trust_what_the_rules_sign(&mut self, index: usize, trusted: &mut Vec<usize>) -> Reading<()> {
        self.charge_comparisons(self.rules.len())?;
        let certificate = self.held_at(index)?;
        let mut parts = None;
        for position in 0..self.rules.len() {
            let Some(stored) = self.rules.get(position).copied() else {
                continue;
            };
            let rule = stored.rule;
            let gained = self.not_yet_trusted(index, TrustedPurposes::of(rule.uses))?;
            if !gained.are_none()
                && rule.subject == certificate.issuer
                && self.rule_may_issue(stored, certificate)?
                && self.signed_by(index, &AuthorisedKey::OfItsRule(rule), &mut parts)?
                    == SignedBy::ThisKey
            {
                self.trust(index, gained, trusted)?;
            }
        }
        Ok(())
    }

    fn trust_what_the_embedded_sign(
        &mut self,
        awaiting: &mut Awaiting,
        trusted: &mut Vec<usize>,
    ) -> Reading<()> {
        let index = awaiting.index;
        let certificate = self.held_at(index)?;
        let newest = trusted.len();
        self.charge_comparisons(newest.saturating_sub(awaiting.asked).saturating_add(1))?;
        let mut parts = None;
        for position in std::mem::replace(&mut awaiting.asked, newest)..newest {
            let Some(&by) = trusted.get(position) else {
                continue;
            };
            let issuer = self.held_at(by)?;
            let issuers = self.standing_at(by)?.trusted;
            let gained = self.not_yet_trusted(index, issuers)?;
            if !gained.are_none()
                && issuer.subject == certificate.issuer
                && issuer.may_issue(&certificate, VouchedForBy::ItsOwnExtensionsAlone)
                && self.signed_by_the_embedded(index, by, &mut parts)? == SignedBy::ThisKey
            {
                self.trust(index, gained, trusted)?;
            }
        }
        Ok(())
    }

    fn not_yet_trusted(
        &mut self,
        index: usize,
        issuers: TrustedPurposes,
    ) -> Reading<TrustedPurposes> {
        let standing = self.standing_at(index)?;
        Ok(TrustedPurposes::that_every_grant_allows(standing.possible)
            .within(issuers)
            .beyond(standing.trusted))
    }

    fn trust(
        &mut self,
        index: usize,
        gained: TrustedPurposes,
        trusted: &mut Vec<usize>,
    ) -> Reading<()> {
        let signs_certificates = self.held_at(index)?.uses.certificate_signing;
        let standing = self.standing_at(index)?;
        standing.trusted = standing.trusted.together_with(gained);
        if signs_certificates {
            trusted.push(index);
        }
        Ok(())
    }

    fn signed_by_the_embedded(
        &mut self,
        index: usize,
        issuer: usize,
        parts: &mut Option<SignedParts>,
    ) -> Reading<SignedBy> {
        let Some(key) = self.standing_at(issuer)?.key.take() else {
            return Ok(SignedBy::AnotherKey);
        };
        let signed_by = self.signed_by(index, &key, parts);
        self.standing_at(issuer)?.key.get_or_insert(key);
        signed_by
    }

    fn signed_by(
        &mut self,
        index: usize,
        key: &AuthorisedKey<'_>,
        parts: &mut Option<SignedParts>,
    ) -> Reading<SignedBy> {
        let parts = match parts {
            Some(parts) => parts,
            None => parts.insert(self.signed_parts_of(self.held_at(index)?)?),
        };
        let signed_by = match &parts.under_a_known_algorithm {
            None => SignedBy::AnUnknownAlgorithm,
            Some(signed) => {
                let verifies = key.verifies(
                    &signed.signature,
                    signed.algorithm,
                    &signed.digest,
                    self.encoded.work(),
                    self.memory,
                )?;
                if verifies {
                    SignedBy::ThisKey
                } else {
                    SignedBy::AnotherKey
                }
            }
        };
        if signed_by != SignedBy::AnotherKey {
            let its_own_key = || AuthorisedKey::SignedIntoItsCertificate {
                modulus: parts.modulus.clone(),
                exponent: parts.exponent.clone(),
            };
            self.standing_at(index)?.key.get_or_insert_with(its_own_key);
        }
        Ok(signed_by)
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
        self.charge_comparisons(self.held.len())?;
        let mut trusted = false;
        let mut signer: Option<Signer> = None;
        for (held, standing) in self.held.iter().zip(&self.standings) {
            let Some(key) = standing.key.as_ref().filter(|_| {
                standing.possible.one_allows(purpose)
                    && held.issuer == issuer
                    && held.serial == serial
            }) else {
                continue;
            };
            if key.verifies(
                signature,
                algorithm,
                digest,
                self.encoded.work(),
                self.memory,
            )? {
                trusted |= standing.trusted.include(purpose);
                let validity = held.validity_readings();
                signer = Some(Signer {
                    validity: match signer {
                        Some(another) => another
                            .validity
                            .zip(validity)
                            .map(|(one, other)| one.while_both_hold(other)),
                        None => validity,
                    },
                });
            }
        }
        Ok(signer.filter(|_| trusted))
    }

    fn rule_may_issue(
        &self,
        stored: StoredRule<'_>,
        certificate: HeldCertificate,
    ) -> Reading<bool> {
        let rule = stored.rule;
        Ok(rule.uses.certificate_signing
            && within_the_rules_validity(rule, certificate.validity_readings())
            && match stored.key_where_its_subject_is_embedded {
                Some(key) => {
                    self.vouches_beside_its_embedded_certificates(rule, key, certificate)?
                }
                None => true,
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

    fn signed_parts_of(&self, certificate: HeldCertificate) -> Reading<SignedParts> {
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
            return Err(Unread::Structure);
        }
        let digest_length = read.digest_algorithm.map_or(0, DigestAlgorithm::length);
        let parts_length = read
            .signature
            .length
            .saturating_add(u64::try_from(digest_length).unwrap_or(u64::MAX));
        let room = self
            .encoded
            .room_for(parts_length)
            .ok_or(Unread::Structure)?;
        let under_a_known_algorithm = match read.digest_algorithm {
            Some(algorithm) => Some(SignedDigest {
                algorithm,
                signature: signed.bytes(read.signature.at, read.signature.length)?,
                digest: signed
                    .digest_of(algorithm, &[], &[read.to_be_signed])?
                    .as_slice()
                    .to_vec(),
            }),
            None => None,
        };
        Ok(SignedParts {
            under_a_known_algorithm,
            modulus: read.modulus,
            exponent: read.exponent,
            _room: room,
        })
    }

    fn standing_at(&mut self, index: usize) -> Reading<&mut Standing<'r>> {
        self.standings.get_mut(index).ok_or(Unread::Structure)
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]
mod tests {
    use debar_image::SecondsSinceTheEpoch;
    use debar_matching::{CertificateUses, WorkMeter};

    use super::*;

    const EVERY_USE: CertificateUses = CertificateUses {
        code_signing: true,
        time_stamping: true,
        certificate_signing: true,
    };
    const ISSUERS: usize = 60;
    const AWAITING: usize = 50;
    const EVERY_AWAITING_ASKS_EVERY_ISSUER: usize = ISSUERS * AWAITING;

    fn one_rule() -> TrustingRules {
        TrustingRules::listed_newest_first(vec![TrustingRule {
            subject: [1; SHA1_LENGTH],
            serial: None,
            modulus: vec![1; 128],
            exponent: 65537,
            uses: EVERY_USE,
            not_before: SecondsSinceTheEpoch(0),
        }])
    }

    fn certificate_covered_by_the_rule(uses: CertificateUses, trusted: bool) -> HeldCertificate {
        HeldCertificate {
            at: 0,
            subject: [1; SHA1_LENGTH],
            issuer: [2; SHA1_LENGTH],
            serial: [3; SHA1_LENGTH],
            key: [4; KEY_DIGEST_LENGTH],
            validity: Validity {
                not_before: SecondsSinceTheEpoch(0),
                not_after: SecondsSinceTheEpoch(1),
            },
            validity_as_written: None,
            uses,
            stated_authority: StatedAuthority::Named,
            digest_algorithm: None,
            covering_rule: Some(0),
            trusted_directly: trusted,
        }
    }

    fn certificate_nobody_issued() -> HeldCertificate {
        HeldCertificate {
            subject: [5; SHA1_LENGTH],
            issuer: [6; SHA1_LENGTH],
            covering_rule: None,
            ..certificate_covered_by_the_rule(EVERY_USE, false)
        }
    }

    fn work_beside(issuers: HeldCertificate) -> u64 {
        let work = WorkMeter::unlimited();
        let memory = TrustMemory::bounded_by(None);
        let nothing: &[u8] = &[];
        let encoded = Encoded::new(&nothing, &work);
        let mut held = vec![certificate_nobody_issued(); AWAITING];
        held.extend(vec![issuers; ISSUERS]);
        let whole = Span { at: 0, length: 0 };
        let store = TrustStore::built(&one_rule(), &held, &encoded, whole, &memory).map(|_| ());
        assert!(store.is_ok());
        work.spent()
    }

    fn work_of_every_question() -> u64 {
        let work = WorkMeter::unlimited();
        work.charge_setup_within_the_budget(SetupWork::Certificate(CertificateWork::Compared {
            pairs: EVERY_AWAITING_ASKS_EVERY_ISSUER,
        }))
        .unwrap();
        work.spent()
    }

    #[test]
    fn asking_every_issuer_what_it_may_grant_is_charged() {
        let issuing_nothing = CertificateUses {
            certificate_signing: false,
            ..EVERY_USE
        };
        let asked = work_beside(certificate_covered_by_the_rule(EVERY_USE, false));
        let not_asked = work_beside(certificate_covered_by_the_rule(issuing_nothing, false));
        assert!(
            asked - not_asked >= work_of_every_question(),
            "{asked} against {not_asked} where none issues, for questions of {}",
            work_of_every_question()
        );
    }

    #[test]
    fn asking_every_trusted_issuer_for_its_trust_is_charged() {
        let asked = work_beside(certificate_covered_by_the_rule(EVERY_USE, true));
        let not_asked = work_beside(certificate_covered_by_the_rule(EVERY_USE, false));
        assert!(
            asked - not_asked >= work_of_every_question() * 9 / 10,
            "{asked} against {not_asked} where none is trusted, for questions of {}",
            work_of_every_question()
        );
    }

    #[test]
    fn the_room_asked_for_holds_every_list_at_its_longest() {
        let held = 1000;
        let grants: Vec<GrantMade> = Vec::with_capacity(held * DIFFERENT_GRANTS);
        let awaiting: Vec<Awaiting> = Vec::with_capacity(held);
        let standings: Vec<Standing<'_>> = Vec::with_capacity(held);
        let longest_modulus_and_exponent = 2 * usize::try_from(LONGEST_MODULUS).unwrap();
        let bytes = grants.capacity() * size_of::<GrantMade>()
            + awaiting.capacity() * size_of::<Awaiting>()
            + standings.capacity() * size_of::<Standing<'_>>()
            + held * longest_modulus_and_exponent;
        assert!(TrustStore::bookkeeping_bytes(0, held) >= u64::try_from(bytes).unwrap());
    }
}
