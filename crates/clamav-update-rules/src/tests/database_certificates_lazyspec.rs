#![allow(clippy::unwrap_used)]

use const_oid::ObjectIdentifier;

use crate::certificate_chains::CertificateAgainstItsLimit;
use crate::certificate_limits::CertificateLimit;
use crate::signatures::{DetachedSignatureInvalid, DetachedVerification};
use crate::signatures_by_a_chain::{
    AUTHORITY_KEY, BASIC_CONSTRAINTS, DAY_2026, DAY_2030, FROM_2020_TO_2049, IN_2026_ONLY, Issued,
    Key, ROOT_KEY, SIGNER_KEY, Validity, an_authority, extension, signature_line, tagged,
    verified_through,
};

const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const ALTERNATIVE_NAMES: &[u8] = &[0x55, 0x1d, 0x11];
const NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const REVOCATION_LISTS: &[u8] = &[0x55, 0x1d, 0x1f];
const CERTIFICATE_POLICIES: &[u8] = &[0x55, 0x1d, 0x20];
const POLICY_MAPPINGS: &[u8] = &[0x55, 0x1d, 0x21];
const POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x24];
const INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1d, 0x36];
const OCSP_NO_CHECK: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05];
const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const NETSCAPE_TYPE: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01];
const UNKNOWN: &[u8] = &[0x2a, 0x03, 0x04];
const NULL: &[u8] = &[0x05, 0x00];

const SERVERS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const PROGRAMS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
const MAIL: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04];
const ANY_PURPOSE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

const DIGITAL_SIGNATURE: u8 = 0x80;
const NON_REPUDIATION: u8 = 0x40;
const KEY_ENCIPHERMENT: u8 = 0x20;
const CERTIFICATE_SIGNING: u8 = 0x04;
const NETSCAPE_CLIENT: u8 = 0x80;
const NETSCAPE_SERVER: u8 = 0x40;
const NETSCAPE_MAIL: u8 = 0x20;

fn key_usage(bits: u8) -> Vec<u8> {
    extension(KEY_USAGE, true, &tagged(0x03, &[0x00, bits]))
}

fn netscape_type(bits: u8) -> Vec<u8> {
    extension(NETSCAPE_TYPE, false, &tagged(0x03, &[0x00, bits]))
}

fn purposes(named: &[&[u8]]) -> Vec<u8> {
    let named: Vec<u8> = named.iter().flat_map(|arcs| tagged(0x06, arcs)).collect();
    extension(EXTENDED_KEY_USAGE, false, &tagged(0x30, &named))
}

fn policy_limits() -> Vec<Vec<u8>> {
    let mapped = [tagged(0x06, UNKNOWN), tagged(0x06, UNKNOWN)].concat();
    vec![
        extension(POLICY_MAPPINGS, true, &tagged(0x30, &tagged(0x30, &mapped))),
        extension(
            POLICY_CONSTRAINTS,
            true,
            &tagged(0x30, &tagged(0x80, &[0x00])),
        ),
        extension(INHIBIT_ANY_POLICY, true, &tagged(0x02, &[0x00])),
    ]
}

fn an_authority_above_at_most(most: &[u8]) -> Vec<u8> {
    let constraints = [tagged(0x01, &[0xff]), tagged(0x02, most)].concat();
    extension(BASIC_CONSTRAINTS, true, &tagged(0x30, &constraints))
}

fn names_permitted(critical: bool) -> Vec<u8> {
    let subtree = tagged(0x30, &tagged(0x82, b"example.org"));
    let constraints = tagged(0x30, &tagged(0xa0, &subtree));
    extension(NAME_CONSTRAINTS, critical, &constraints)
}

struct Chain {
    root: Vec<Vec<u8>>,
    between: Vec<Authority>,
    signer: Vec<Vec<u8>>,
    signer_validity: Validity,
}

struct Authority {
    holder: &'static str,
    key: &'static Key,
    extensions: Vec<Vec<u8>>,
}

fn authority(holder: &'static str, extensions: Vec<Vec<u8>>) -> Authority {
    Authority {
        holder,
        key: &AUTHORITY_KEY,
        extensions,
    }
}

impl Chain {
    fn unlimited() -> Self {
        Self {
            root: vec![an_authority()],
            between: vec![authority("authority", vec![an_authority()])],
            signer: Vec::new(),
            signer_validity: FROM_2020_TO_2049,
        }
    }

    fn signer_stating(signer: Vec<Vec<u8>>) -> Self {
        Self {
            signer,
            ..Self::unlimited()
        }
    }

    fn authority_stating(extensions: Vec<Vec<u8>>) -> Self {
        Self {
            between: vec![authority("authority", extensions)],
            ..Self::unlimited()
        }
    }

    fn root_stating(root: Vec<Vec<u8>>) -> Self {
        Self {
            root,
            ..Self::unlimited()
        }
    }

    fn through(between: Vec<Authority>) -> Self {
        Self {
            between,
            ..Self::unlimited()
        }
    }

    fn certificates(&self) -> Vec<Vec<u8>> {
        let certificate = |holder, key, serial, issuer, issuer_key, extensions: &[Vec<u8>]| {
            Issued {
                holder,
                key,
                serial,
                issuer,
                issuer_key,
                extensions: extensions.to_vec(),
                validity: FROM_2020_TO_2049,
            }
            .certificate()
        };
        let mut certificates = vec![certificate(
            "root", &ROOT_KEY, 1, "root", &ROOT_KEY, &self.root,
        )];
        let mut issuer: (&str, &Key) = ("root", &ROOT_KEY);
        for (serial, between) in (2..).zip(&self.between) {
            certificates.push(certificate(
                between.holder,
                between.key,
                serial,
                issuer.0,
                issuer.1,
                &between.extensions,
            ));
            issuer = (between.holder, between.key);
        }
        let signer = Issued {
            holder: "signer",
            key: &SIGNER_KEY,
            serial: 9,
            issuer: issuer.0,
            issuer_key: issuer.1,
            extensions: self.signer.clone(),
            validity: self.signer_validity,
        };
        certificates.push(signer.certificate());
        certificates
    }

    fn verified_at(&self, moment: i64) -> DetachedVerification {
        let certificates = self.certificates();
        verified_through(&certificates[0], &[signature_line(&certificates)], moment)
    }
}

fn against(holder: &str, limit: CertificateLimit) -> DetachedVerification {
    DetachedVerification::Invalid(DetachedSignatureInvalid::CertificateAgainstItsLimit(
        CertificateAgainstItsLimit {
            holder: format!("CN={holder}"),
            limit,
        },
    ))
}

type Refused = (Chain, &'static str, CertificateLimit);

fn unreadable_or_repeated(arcs: &[u8]) -> CertificateLimit {
    CertificateLimit::UnreadableOrRepeatedExtension {
        extension: ObjectIdentifier::from_bytes(arcs).unwrap(),
    }
}

fn limits_broken_in_any_place() -> Vec<(Vec<Vec<u8>>, CertificateLimit)> {
    let without_mail = CertificateLimit::PurposesWithoutMailProtection;
    let unknown = CertificateLimit::UnknownCriticalExtension {
        extension: ObjectIdentifier::from_bytes(UNKNOWN).unwrap(),
    };
    vec![
        (vec![extension(UNKNOWN, true, NULL)], unknown),
        (vec![purposes(&[SERVERS, PROGRAMS])], without_mail),
        (vec![purposes(&[ANY_PURPOSE])], without_mail),
        (vec![purposes(&[])], without_mail),
        (
            vec![purposes(&[MAIL]), purposes(&[MAIL])],
            unreadable_or_repeated(EXTENDED_KEY_USAGE),
        ),
        (
            vec![extension(EXTENDED_KEY_USAGE, false, NULL)],
            unreadable_or_repeated(EXTENDED_KEY_USAGE),
        ),
        (
            vec![extension(KEY_USAGE, false, &[])],
            unreadable_or_repeated(KEY_USAGE),
        ),
        (
            vec![extension(NETSCAPE_TYPE, false, NULL)],
            unreadable_or_repeated(NETSCAPE_TYPE),
        ),
    ]
}

fn signers_against_a_limit() -> Vec<Refused> {
    let mut signers = limits_broken_in_any_place();
    signers.extend([
        (
            vec![key_usage(KEY_ENCIPHERMENT | CERTIFICATE_SIGNING)],
            CertificateLimit::KeyUsageWithoutSigningData,
        ),
        (
            vec![key_usage(0)],
            CertificateLimit::KeyUsageWithoutSigningData,
        ),
        (
            vec![netscape_type(NETSCAPE_SERVER)],
            CertificateLimit::PurposesWithoutMailProtection,
        ),
    ]);
    signers
        .into_iter()
        .map(|(stated, limit)| (Chain::signer_stating(stated), "signer", limit))
        .collect()
}

fn authorities_against_a_limit() -> Vec<Refused> {
    let mut authorities = limits_broken_in_any_place();
    authorities.extend([
        (
            vec![key_usage(DIGITAL_SIGNATURE)],
            CertificateLimit::KeyUsageWithoutSigningCertificates,
        ),
        (
            vec![names_permitted(true)],
            CertificateLimit::NamesItMayCertify,
        ),
        (
            vec![names_permitted(false)],
            CertificateLimit::NamesItMayCertify,
        ),
        (
            vec![an_authority()],
            unreadable_or_repeated(BASIC_CONSTRAINTS),
        ),
    ]);
    let mut refused: Vec<Refused> = authorities
        .into_iter()
        .flat_map(|(mut stated, limit)| {
            stated.push(an_authority());
            [
                (Chain::authority_stating(stated.clone()), "authority", limit),
                (Chain::root_stating(stated), "root", limit),
            ]
        })
        .collect();
    let none = CertificateLimit::NotAnAuthority;
    let stated_false = tagged(0x30, &tagged(0x01, &[0x00]));
    let no_authority_in_words = vec![extension(BASIC_CONSTRAINTS, true, &stated_false)];
    let negative = vec![an_authority_above_at_most(&[0xff])];
    let no_authority = vec![extension(BASIC_CONSTRAINTS, true, &tagged(0x30, &[]))];
    refused.extend(
        [
            (Vec::new(), none),
            (vec![key_usage(CERTIFICATE_SIGNING)], none),
            (no_authority, none),
            (no_authority_in_words, none),
            (negative, unreadable_or_repeated(BASIC_CONSTRAINTS)),
        ]
        .map(|(stated, limit)| (Chain::authority_stating(stated), "authority", limit)),
    );
    refused
}

fn path_lengths_exceeded() -> Vec<Refused> {
    let one_above_another = |upper| {
        vec![
            authority("upper", vec![upper]),
            authority("authority", vec![an_authority()]),
        ]
    };
    vec![
        (
            Chain::through(one_above_another(an_authority_above_at_most(&[0x00]))),
            "upper",
            CertificateLimit::AuthoritiesBelow { most: 0 },
        ),
        (
            Chain {
                root: vec![an_authority_above_at_most(&[0x01])],
                ..Chain::through(one_above_another(an_authority()))
            },
            "root",
            CertificateLimit::AuthoritiesBelow { most: 1 },
        ),
    ]
}

#[test]
fn a_database_whose_signature_rests_on_a_certificate_used_against_a_limit_it_states_is_refused_naming_the_limit()
 {
    const REQUIREMENT: &str = "A Database Whose Signature Rests On A Certificate Used Against A Limit It States Is Refused, Naming The Limit";
    let refused = signers_against_a_limit()
        .into_iter()
        .chain(authorities_against_a_limit())
        .chain(path_lengths_exceeded());
    for (number, (mut chain, holder, limit)) in refused.enumerate() {
        assert_eq!(
            chain.verified_at(DAY_2026),
            against(holder, limit),
            "{REQUIREMENT}: {number}"
        );
        chain.signer_validity = IN_2026_ONLY;
        assert_eq!(
            chain.verified_at(DAY_2030),
            against(holder, limit),
            "{REQUIREMENT}: {number}, once it has expired"
        );
    }
}

#[test]
fn a_database_whose_certificates_keep_every_limit_they_state_is_taken() {
    const REQUIREMENT: &str = "A Database Whose Certificates Keep Every Limit They State Is Taken";
    let that_limit_nothing = || {
        vec![
            extension(UNKNOWN, false, NULL),
            extension(ALTERNATIVE_NAMES, true, &tagged(0x30, &[])),
            extension(REVOCATION_LISTS, true, &tagged(0x30, &[])),
            extension(CERTIFICATE_POLICIES, true, &tagged(0x30, &[])),
        ]
    };
    let with = |mut extensions: Vec<Vec<u8>>, more: &[Vec<u8>]| {
        extensions.extend_from_slice(more);
        extensions
    };
    let in_its_own_name = |above: &[u8]| {
        vec![
            authority("top", vec![an_authority_above_at_most(above)]),
            Authority {
                key: &ROOT_KEY,
                ..authority("authority", vec![an_authority_above_at_most(&[0x00])])
            },
            authority("authority", vec![an_authority_above_at_most(&[0x00])]),
        ]
    };
    for (number, chain) in [
        Chain::unlimited(),
        Chain {
            root: vec![an_authority(), key_usage(CERTIFICATE_SIGNING)],
            between: vec![authority(
                "authority",
                vec![
                    an_authority_above_at_most(&[0x00]),
                    key_usage(CERTIFICATE_SIGNING),
                ],
            )],
            signer: vec![key_usage(DIGITAL_SIGNATURE | NON_REPUDIATION)],
            ..Chain::unlimited()
        },
        Chain::signer_stating(vec![key_usage(NON_REPUDIATION)]),
        Chain::signer_stating(vec![key_usage(DIGITAL_SIGNATURE)]),
        Chain::signer_stating(vec![purposes(&[SERVERS, MAIL])]),
        Chain::signer_stating(vec![purposes(&[MAIL, SERVERS])]),
        Chain {
            signer: vec![extension(OCSP_NO_CHECK, true, NULL)],
            ..Chain::authority_stating(with(policy_limits(), &[an_authority()]))
        },
        Chain::signer_stating(vec![netscape_type(NETSCAPE_CLIENT)]),
        Chain::signer_stating(vec![netscape_type(NETSCAPE_MAIL)]),
        Chain::signer_stating(that_limit_nothing()),
        Chain::authority_stating(with(that_limit_nothing(), &[an_authority()])),
        Chain::root_stating(with(that_limit_nothing(), &[an_authority()])),
        Chain::authority_stating(vec![an_authority(), purposes(&[MAIL])]),
        Chain::authority_stating(vec![an_authority(), netscape_type(NETSCAPE_SERVER)]),
        Chain::authority_stating(vec![an_authority_above_at_most(&[0x7f; 9])]),
        Chain::authority_stating(vec![extension(
            BASIC_CONSTRAINTS,
            true,
            &[&tagged(0x30, &tagged(0x01, &[0x01]))[..], NULL].concat(),
        )]),
        Chain {
            signer: vec![an_authority()],
            ..Chain::authority_stating(vec![an_authority_above_at_most(&[0x00])])
        },
        Chain {
            root: vec![an_authority_above_at_most(&[0x02])],
            ..Chain::through(in_its_own_name(&[0x01]))
        },
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            chain.verified_at(DAY_2026),
            DetachedVerification::Verified,
            "{REQUIREMENT}: {number}"
        );
    }

    let sound = Chain::unlimited().certificates();
    for beside in [
        Chain::authority_stating(vec![an_authority(), purposes(&[SERVERS])]),
        Chain::authority_stating(vec![an_authority(), names_permitted(true)]),
        Chain::authority_stating(Vec::new()),
    ] {
        let mut certificates = sound.clone();
        certificates.push(beside.certificates()[1].clone());
        assert_eq!(
            verified_through(&sound[0], &[signature_line(&certificates)], DAY_2026),
            DetachedVerification::Verified,
            "{REQUIREMENT}: a sound chain beside one that is not"
        );
    }
}

#[test]
fn a_chain_within_a_path_length_is_found_behind_another_to_the_same_authority_beyond_it() {
    let issued = |holder, key, serial, issuer, issuer_key, extensions| {
        Issued {
            holder,
            key,
            serial,
            issuer,
            issuer_key,
            extensions,
            validity: FROM_2020_TO_2049,
        }
        .certificate()
    };
    let limited_root = |most| {
        let extensions = vec![an_authority_above_at_most(&[most])];
        issued("root", &ROOT_KEY, 1, "root", &ROOT_KEY, extensions)
    };
    let authority = |holder, key, serial, issuer, issuer_key| {
        issued(
            holder,
            key,
            serial,
            issuer,
            issuer_key,
            vec![an_authority()],
        )
    };
    let through_another = [
        authority("authority", &AUTHORITY_KEY, 2, "another", &AUTHORITY_KEY),
        authority("another", &AUTHORITY_KEY, 3, "upper", &ROOT_KEY),
    ];
    let through_its_own_name = [
        authority("authority", &AUTHORITY_KEY, 4, "authority", &ROOT_KEY),
        authority("authority", &ROOT_KEY, 5, "upper", &ROOT_KEY),
    ];
    let shared = [
        authority("upper", &ROOT_KEY, 6, "root", &ROOT_KEY),
        issued(
            "signer",
            &SIGNER_KEY,
            9,
            "authority",
            &AUTHORITY_KEY,
            Vec::new(),
        ),
    ];
    let verified_with = |most, authorities: &[&[Vec<u8>]]| {
        let root = limited_root(most);
        let certificates = [
            &authorities.concat()[..],
            &shared,
            std::slice::from_ref(&root),
        ]
        .concat();
        verified_through(&root, &[signature_line(&certificates)], DAY_2026)
    };

    for authorities in [
        [&through_another[..], &through_its_own_name],
        [&through_its_own_name[..], &through_another],
    ] {
        assert_eq!(
            verified_with(2, &authorities),
            DetachedVerification::Verified
        );
    }
    for authorities in [&through_another, &through_its_own_name] {
        assert_eq!(
            verified_with(1, &[authorities]),
            against("root", CertificateLimit::AuthoritiesBelow { most: 1 })
        );
    }
    assert_eq!(
        verified_with(2, &[&through_another]),
        against("root", CertificateLimit::AuthoritiesBelow { most: 2 })
    );
}
