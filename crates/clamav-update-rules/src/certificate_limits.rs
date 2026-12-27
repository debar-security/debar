use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_CERTIFICATE_POLICIES, ID_CE_CRL_DISTRIBUTION_POINTS,
    ID_CE_EXT_KEY_USAGE, ID_CE_INHIBIT_ANY_POLICY, ID_CE_KEY_USAGE, ID_CE_NAME_CONSTRAINTS,
    ID_CE_POLICY_CONSTRAINTS, ID_CE_POLICY_MAPPINGS, ID_CE_SUBJECT_ALT_NAME,
    ID_KP_EMAIL_PROTECTION,
};
use const_oid::db::rfc6960::ID_PKIX_OCSP_NOCHECK;
use der::asn1::{AnyRef, BitStringRef, UintRef};
use der::{Decode as _, Reader, SliceReader, Tag, Tagged as _};
use x509_cert::Certificate;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::KeyUsage;

const NETSCAPE_CERTIFICATE_TYPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.113730.1.1");
const NETSCAPE_CLIENT_OR_MAIL: [usize; 2] = [0, 2];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateLimit {
    UnknownCriticalExtension { extension: ObjectIdentifier },
    UnreadableOrRepeatedExtension { extension: ObjectIdentifier },
    KeyUsageWithoutSigningData,
    KeyUsageWithoutSigningCertificates,
    PurposesWithoutMailProtection,
    NotAnAuthority,
    AuthoritiesBelow { most: u64 },
    NamesItMayCertify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlaceInTheChain {
    Signer,
    Authority { authorities_below: u64 },
}

#[derive(Debug, Clone, Copy)]
struct BasicConstraints {
    authority: bool,
    most_authorities_below: Option<u64>,
}

#[derive(Debug, Default)]
pub(crate) struct StatedLimits {
    basic_constraints: Option<BasicConstraints>,
    key_usage: Option<KeyUsage>,
    purposes_protect_mail: Option<bool>,
    netscape_type_signs_data: Option<bool>,
    names_it_may_certify: bool,
}

impl StatedLimits {
    pub(crate) fn read_from(certificate: &Certificate) -> Result<Self, CertificateLimit> {
        let mut limits = Self::default();
        for extension in certificate.tbs_certificate.extensions.iter().flatten() {
            limits.take(extension)?;
        }
        Ok(limits)
    }

    fn take(&mut self, extension: &Extension) -> Result<(), CertificateLimit> {
        match extension.extn_id {
            ID_CE_BASIC_CONSTRAINTS => {
                state_once(&mut self.basic_constraints, extension, basic_constraints)
            }
            ID_CE_KEY_USAGE => state_once(&mut self.key_usage, extension, KeyUsage::decode),
            ID_CE_EXT_KEY_USAGE => state_once(
                &mut self.purposes_protect_mail,
                extension,
                purposes_protect_mail,
            ),
            NETSCAPE_CERTIFICATE_TYPE => state_once(
                &mut self.netscape_type_signs_data,
                extension,
                netscape_type_signs_data,
            ),
            ID_CE_NAME_CONSTRAINTS => {
                self.names_it_may_certify = true;
                Ok(())
            }
            ID_CE_SUBJECT_ALT_NAME
            | ID_CE_CRL_DISTRIBUTION_POINTS
            | ID_CE_CERTIFICATE_POLICIES
            | ID_CE_POLICY_MAPPINGS
            | ID_CE_POLICY_CONSTRAINTS
            | ID_CE_INHIBIT_ANY_POLICY
            | ID_PKIX_OCSP_NOCHECK => Ok(()),
            unknown if extension.critical => {
                Err(CertificateLimit::UnknownCriticalExtension { extension: unknown })
            }
            _ => Ok(()),
        }
    }

    pub(crate) fn allow(&self, place: PlaceInTheChain) -> Result<(), CertificateLimit> {
        if self.purposes_protect_mail == Some(false) {
            return Err(CertificateLimit::PurposesWithoutMailProtection);
        }
        match place {
            PlaceInTheChain::Signer => self.allow_signing_data(),
            PlaceInTheChain::Authority { authorities_below } => {
                self.allow_certifying_above(authorities_below)
            }
        }
    }

    fn allow_signing_data(&self) -> Result<(), CertificateLimit> {
        if self.netscape_type_signs_data == Some(false) {
            return Err(CertificateLimit::PurposesWithoutMailProtection);
        }
        if self
            .key_usage
            .is_some_and(|usage| !usage.digital_signature() && !usage.non_repudiation())
        {
            return Err(CertificateLimit::KeyUsageWithoutSigningData);
        }
        Ok(())
    }

    fn allow_certifying_above(&self, authorities_below: u64) -> Result<(), CertificateLimit> {
        let constraints = self
            .basic_constraints
            .filter(|constraints| constraints.authority)
            .ok_or(CertificateLimit::NotAnAuthority)?;
        if self.key_usage.is_some_and(|usage| !usage.key_cert_sign()) {
            return Err(CertificateLimit::KeyUsageWithoutSigningCertificates);
        }
        if let Some(most) = constraints.most_authorities_below
            && authorities_below > most
        {
            return Err(CertificateLimit::AuthoritiesBelow { most });
        }
        if self.names_it_may_certify {
            return Err(CertificateLimit::NamesItMayCertify);
        }
        Ok(())
    }
}

fn state_once<'e, T>(
    stated: &mut Option<T>,
    extension: &'e Extension,
    read: impl Fn(&mut SliceReader<'e>) -> der::Result<T>,
) -> Result<(), CertificateLimit> {
    let limit = SliceReader::new(extension.extn_value.as_bytes())
        .and_then(|mut value| read(&mut value))
        .ok()
        .filter(|_| stated.is_none())
        .ok_or(CertificateLimit::UnreadableOrRepeatedExtension {
            extension: extension.extn_id,
        })?;
    *stated = Some(limit);
    Ok(())
}

fn basic_constraints(value: &mut SliceReader<'_>) -> der::Result<BasicConstraints> {
    value.sequence(|fields| {
        Ok(BasicConstraints {
            authority: true_in_any_form(fields)?,
            most_authorities_below: Option::<UintRef<'_>>::decode(fields)?
                .and_then(|most| number_unless_beyond_any_chain(most.as_bytes())),
        })
    })
}

fn true_in_any_form<'f>(fields: &mut impl Reader<'f>) -> der::Result<bool> {
    if fields.peek_byte() != Some(Tag::Boolean.octet()) {
        return Ok(false);
    }
    match AnyRef::decode(fields)?.value() {
        [byte] => Ok(*byte != 0),
        _ => Err(Tag::Boolean.length_error()),
    }
}

fn number_unless_beyond_any_chain(digits: &[u8]) -> Option<u64> {
    digits.iter().try_fold(0u64, |number, digit| {
        number.checked_mul(256)?.checked_add(u64::from(*digit))
    })
}

fn purposes_protect_mail(value: &mut SliceReader<'_>) -> der::Result<bool> {
    value.sequence(|purposes| {
        let mut protect_mail = false;
        while !purposes.is_finished() {
            let purpose = AnyRef::decode(purposes)?;
            purpose.tag().assert_eq(Tag::ObjectIdentifier)?;
            protect_mail |= purpose.value() == ID_KP_EMAIL_PROTECTION.as_bytes();
        }
        Ok(protect_mail)
    })
}

fn netscape_type_signs_data(value: &mut SliceReader<'_>) -> der::Result<bool> {
    let types = BitStringRef::decode(value)?;
    Ok(NETSCAPE_CLIENT_OR_MAIL
        .iter()
        .any(|signs| types.bits().nth(*signs) == Some(true)))
}
