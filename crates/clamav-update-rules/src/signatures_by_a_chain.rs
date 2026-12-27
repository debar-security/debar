#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use base64ct::{Base64, Encoding as _};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha256};

use crate::certificate_dates::DatabaseValidityMoment;
use crate::detached_signature_file::{DetachedSignatureFile, DetachedSignatureFileTooLong};
use crate::signatures::{
    DetachedSignatureInvalid, DetachedVerification, detached_signature_reaches,
};

const LEVEL: u32 = 234;
const KEY_BYTES: usize = 128;
const CONTAINER: &[u8] = b"a container";
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub(crate) const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

pub(crate) const DAY_2026: i64 = 1_767_225_600;
pub(crate) const DAY_2030: i64 = 1_893_456_000;
const LAST_SECOND_OF_9999: i64 = 253_402_300_799;

pub(crate) struct Key {
    modulus: &'static str,
    private_exponent: &'static str,
}

pub(crate) const ROOT_KEY: Key = Key {
    modulus: "d6a5498ce067bdde7741e64d369d19e113d227096f6b8ff98ba2be4578ba3db0b404c0f83824442741702b1f3fe87b1261a3558502d159edb5a4d82dfc2196010d2740600899c8a7c0642852b093baa2e1d96a6ddc9b4b6844d3d3d74bddf4cf7f329aee9fc48dfb8767816b654918284d4622c6a2ddf623dcd17db5f25f65a7",
    private_exponent: "aaa81bc4401efb5cc720c4049be9684c05c04e7d37f323335b0bf78fb09f12b14d4f8245580dad8a30830825fe5fce8a1ccb0a1188ddfe4bfae1a767585133bb08a82e7b778f074b9a78102a3d02c8c676ccf3f70e617445187f8c08104da3a8462295df38c5fc98a6f94b72afaf60878142486494ecf75a617464af9ba48af1",
};
pub(crate) const AUTHORITY_KEY: Key = Key {
    modulus: "cca69f4925189da181ac5f78f6e3b4ea3e6b5f8b789e4df93d559ca2cb9879158f296fe20ae722a6f1ca53e2727c9a85a4350ece1916565f7753c047232209b0486a9b6b9ec0db3f5712a0dbdd4c1e10a221fc20f17867ddb76f968f8163ce17ded538d168875224400eda6bc68544adaad8bad7f0c66b30a37dc70bc2cf5067",
    private_exponent: "68d73b66d77042e0c873abfd664dc512f3a342314b3b9e2a7f376aa523b41ae3e6918dd5b94c2bbe66c406314e01738fdf4da7260248253b87000ad2e6b6bb4afed5d8631739f0732ad178f8354760321e4d004bb06ba2af92d8361bf10c6107d636d499cb9e67c9317d168deee1b4440e25c2f82f67054d70107aa6d9f3a491",
};
pub(crate) const SIGNER_KEY: Key = Key {
    modulus: "d7d5fbce5dec86ae52a0df8ca8dd7a3fbdd7e620f4f5d628ae2a9edf4f5dbd2a8822f518c43df05d8dafc876609ce126ba3c824e3ff19dab4bda777b1031599f39c7b5cb0b3d435a84a4cbfd2f2c659cf33a11177a9e5146553bb86bcaa56dbfa38de6afb961fdcd5b38480028147e9e264308d0643bff926ae00d10eb5df2e5",
    private_exponent: "9261ee85e7eda2ea57e003bdc24973c0076186129410a74eafd0f82f3c04b767412d744d77cb0a5a68ddef7759cf0c64d7aa7235dfe85ea6eeab1c9dba3dbe29a085e8e31ff39c3ddf54c5b0940be0ff0028e977a99e43f099602490f85573f9fe7d0d7a9d158963e0a48c0d64d2fc6902b35cf230145575d8300584a30f741",
};

impl Key {
    fn number(hex: &str) -> BigUint {
        BigUint::parse_bytes(hex.as_bytes(), 16).unwrap()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let mut encoded = vec![0x00, 0x01];
        encoded.resize(KEY_BYTES - 1 - SHA256_DIGEST_INFO.len() - 32, 0xff);
        encoded.push(0x00);
        encoded.extend(SHA256_DIGEST_INFO);
        encoded.extend(Sha256::digest(message));
        let signature = BigUint::from_bytes_be(&encoded)
            .modpow(
                &Self::number(self.private_exponent),
                &Self::number(self.modulus),
            )
            .to_bytes_be();
        let mut padded = vec![0; KEY_BYTES - signature.len()];
        padded.extend(signature);
        padded
    }

    fn public(&self) -> Vec<u8> {
        let mut modulus = vec![0x00];
        modulus.extend(Self::number(self.modulus).to_bytes_be());
        let numbers = [tagged(0x02, &modulus), tagged(0x02, &[0x01, 0x00, 0x01])].concat();
        let key = [&[0x00][..], &tagged(0x30, &numbers)].concat();
        tagged(
            0x30,
            &[algorithm(RSA_ENCRYPTION), tagged(0x03, &key)].concat(),
        )
    }
}

pub(crate) fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let length = contents.len();
    let mut encoded = vec![tag];
    match (u8::try_from(length), u16::try_from(length)) {
        (Ok(short @ ..0x80), _) => encoded.push(short),
        (Ok(byte), _) => encoded.extend([0x81, byte]),
        (_, long) => {
            encoded.push(0x82);
            encoded.extend(long.unwrap().to_be_bytes());
        }
    }
    encoded.extend_from_slice(contents);
    encoded
}

fn algorithm(arcs: &[u8]) -> Vec<u8> {
    tagged(0x30, &[tagged(0x06, arcs), tagged(0x05, &[])].concat())
}

fn name(common_name: &str) -> Vec<u8> {
    let attribute = [
        tagged(0x06, COMMON_NAME),
        tagged(0x0c, common_name.as_bytes()),
    ]
    .concat();
    tagged(0x30, &tagged(0x31, &tagged(0x30, &attribute)))
}

#[derive(Clone, Copy)]
pub(crate) struct Validity {
    from: (u8, &'static str),
    until: (u8, &'static str),
}

const fn utc(from: &'static str, until: &'static str) -> Validity {
    Validity {
        from: (UTC_TIME, from),
        until: (UTC_TIME, until),
    }
}

const fn generalized(from: &'static str, until: &'static str) -> Validity {
    Validity {
        from: (GENERALIZED_TIME, from),
        until: (GENERALIZED_TIME, until),
    }
}

pub(crate) const IN_2026_ONLY: Validity = utc("260101000000Z", "261231235959Z");
pub(crate) const FROM_2020_TO_2049: Validity = utc("200101000000Z", "491231235959Z");

pub(crate) struct Issued<'a> {
    pub(crate) holder: &'a str,
    pub(crate) key: &'a Key,
    pub(crate) serial: u8,
    pub(crate) issuer: &'a str,
    pub(crate) issuer_key: &'a Key,
    pub(crate) extensions: Vec<Vec<u8>>,
    pub(crate) validity: Validity,
}

impl Issued<'_> {
    pub(crate) fn certificate(&self) -> Vec<u8> {
        let validity = [self.validity.from, self.validity.until]
            .map(|(tag, date)| tagged(tag, date.as_bytes()))
            .concat();
        let mut fields = vec![
            tagged(0xa0, &tagged(0x02, &[0x02])),
            tagged(0x02, &[self.serial]),
            algorithm(SHA256_WITH_RSA),
            name(self.issuer),
            tagged(0x30, &validity),
            name(self.holder),
            self.key.public(),
        ];
        if !self.extensions.is_empty() {
            fields.push(tagged(0xa3, &tagged(0x30, &self.extensions.concat())));
        }
        let to_be_signed = tagged(0x30, &fields.concat());
        let signature = [&[0x00][..], &self.issuer_key.sign(&to_be_signed)].concat();
        tagged(
            0x30,
            &[
                to_be_signed,
                algorithm(SHA256_WITH_RSA),
                tagged(0x03, &signature),
            ]
            .concat(),
        )
    }
}

pub(crate) fn extension(arcs: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical {
        tagged(0x01, &[0xff])
    } else {
        Vec::new()
    };
    tagged(
        0x30,
        &[tagged(0x06, arcs), critical, tagged(0x04, value)].concat(),
    )
}

pub(crate) fn an_authority() -> Vec<u8> {
    let constraints = tagged(0x30, &tagged(0x01, &[0xff]));
    extension(BASIC_CONSTRAINTS, false, &constraints)
}

fn root(validity: Validity) -> Vec<u8> {
    Issued {
        holder: "root",
        key: &ROOT_KEY,
        serial: 1,
        issuer: "root",
        issuer_key: &ROOT_KEY,
        extensions: vec![an_authority()],
        validity,
    }
    .certificate()
}

fn authority(serial: u8, validity: Validity) -> Vec<u8> {
    Issued {
        holder: "authority",
        key: &AUTHORITY_KEY,
        serial,
        issuer: "root",
        issuer_key: &ROOT_KEY,
        extensions: vec![an_authority()],
        validity,
    }
    .certificate()
}

fn signer(validity: Validity) -> Vec<u8> {
    signer_numbered(9, validity)
}

fn signer_numbered(serial: u8, validity: Validity) -> Vec<u8> {
    Issued {
        holder: "signer",
        key: &SIGNER_KEY,
        serial,
        issuer: "authority",
        issuer_key: &AUTHORITY_KEY,
        extensions: Vec::new(),
        validity,
    }
    .certificate()
}

pub(crate) fn signature_line(certificates: &[Vec<u8>]) -> String {
    signature_line_of(&signed_information(certificates, &[9]))
}

fn signature_line_of(information: &[u8]) -> String {
    format!("230::pkcs7-pem:{}", Base64::encode_string(information))
}

fn signed_information(certificates: &[Vec<u8>], signers: &[u8]) -> Vec<u8> {
    let attribute = |arcs: &[u8], value: Vec<u8>| {
        tagged(0x30, &[tagged(0x06, arcs), tagged(0x31, &value)].concat())
    };
    let attributes = [
        attribute(CONTENT_TYPE, tagged(0x06, DATA)),
        attribute(MESSAGE_DIGEST, tagged(0x04, &Sha256::digest(CONTAINER))),
    ]
    .concat();
    let signature = SIGNER_KEY.sign(&tagged(0x31, &attributes));
    let signers: Vec<u8> = signers
        .iter()
        .flat_map(|serial| {
            let fields = [
                tagged(0x02, &[0x01]),
                tagged(
                    0x30,
                    &[name("authority"), tagged(0x02, &[*serial])].concat(),
                ),
                algorithm(SHA256),
                tagged(0xa0, &attributes),
                algorithm(RSA_ENCRYPTION),
                tagged(0x04, &signature),
            ];
            tagged(0x30, &fields.concat())
        })
        .collect();
    let signed_data = [
        tagged(0x02, &[0x01]),
        tagged(0x31, &algorithm(SHA256)),
        tagged(0x30, &tagged(0x06, DATA)),
        tagged(0xa0, &certificates.concat()),
        tagged(0x31, &signers),
    ]
    .concat();
    let content = tagged(0xa0, &tagged(0x30, &signed_data));
    tagged(0x30, &[tagged(0x06, SIGNED_DATA), content].concat())
}

pub(crate) fn verified_through(
    trusted_root: &[u8],
    lines: &[String],
    seconds_since_the_epoch: i64,
) -> DetachedVerification {
    let sign_file = format!("#clamsign-1.0\n{}\n", lines.join("\n"));
    detached_signature_reaches(
        &Sha256::digest(trusted_root).into(),
        CONTAINER,
        DetachedSignatureFile::new("daily-1.cvd.sign", sign_file.as_bytes()).unwrap(),
        LEVEL,
        DatabaseValidityMoment {
            seconds_since_the_epoch,
        },
    )
}

fn verified(certificates: &[Vec<u8>; 3], moment: i64) -> DetachedVerification {
    let [_, _, root] = certificates;
    verified_through(root, &[signature_line(certificates)], moment)
}

fn why_out_of_date(verification: &DetachedVerification) -> Option<String> {
    match verification {
        DetachedVerification::VerifiedByAnOutOfDateCertificate(certificate) => {
            Some(certificate.to_string())
        }
        DetachedVerification::Verified
        | DetachedVerification::Invalid(_)
        | DetachedVerification::CannotVerify => None,
    }
}

#[test]
fn a_chain_valid_at_the_moment_verifies() {
    let chain = [
        signer(IN_2026_ONLY),
        authority(2, FROM_2020_TO_2049),
        root(FROM_2020_TO_2049),
    ];

    assert_eq!(verified(&chain, DAY_2026), DetachedVerification::Verified);
}

#[test]
fn each_certificate_up_to_the_root_is_judged_and_the_one_out_of_date_is_named() {
    let long = FROM_2020_TO_2049;
    for (out_of_date, chain) in [
        (
            "signer",
            [signer(IN_2026_ONLY), authority(2, long), root(long)],
        ),
        (
            "authority",
            [signer(long), authority(2, IN_2026_ONLY), root(long)],
        ),
        (
            "root",
            [signer(long), authority(2, long), root(IN_2026_ONLY)],
        ),
    ] {
        let why = why_out_of_date(&verified(&chain, DAY_2030)).unwrap();
        assert!(
            why.contains("has expired")
                && why.contains(&format!(
                    "that of CN={out_of_date}, valid from 2026-01-01T00:00:00Z until 2026-12-31T23:59:59Z"
                ))
                && why.contains("clock says 2030-01-01T00:00:00Z"),
            "{out_of_date}: {why}"
        );
        let why = why_out_of_date(&verified(&chain, DAY_2026 - 1)).unwrap();
        assert!(
            why.contains("is not valid yet") && why.contains(&format!("CN={out_of_date},")),
            "{out_of_date}: {why}"
        );
    }
}

#[test]
fn a_certificate_is_valid_from_its_first_second_through_its_last() {
    let chain = [
        signer(IN_2026_ONLY),
        authority(2, FROM_2020_TO_2049),
        root(FROM_2020_TO_2049),
    ];
    let last = DAY_2026 + 365 * 86_400 - 1;
    for (moment, valid) in [
        (i64::MIN, false),
        (-1, false),
        (DAY_2026 - 1, false),
        (DAY_2026, true),
        (last, true),
        (last + 1, false),
        (i64::MAX, false),
    ] {
        let verification = verified(&chain, moment);
        assert_eq!(
            verification == DetachedVerification::Verified,
            valid,
            "{moment}: {verification:?}"
        );
        assert_eq!(why_out_of_date(&verification).is_none(), valid, "{moment}");
    }
}

#[test]
fn a_date_is_read_in_either_form_and_up_to_the_year_9999() {
    for (validity, moment, valid) in [
        (utc("700101000000Z", "491231235959Z"), 0, true),
        (utc("260101000000Z", "991231235959Z"), DAY_2026, false),
        (utc("990101000000Z", "491231235959Z"), DAY_2026, true),
        (
            generalized("20260101000000Z", "20500101000000Z"),
            DAY_2030,
            true,
        ),
        (
            generalized("20260101000000Z", "20260102000000Z"),
            DAY_2030,
            false,
        ),
        (
            generalized("20260101000000Z", "99991231235959Z"),
            LAST_SECOND_OF_9999,
            true,
        ),
        (
            generalized("20260101000000Z", "99991231235959Z"),
            LAST_SECOND_OF_9999 + 1,
            false,
        ),
        (
            generalized("20270101000000Z", "20260101000000Z"),
            DAY_2030,
            false,
        ),
    ] {
        let always = generalized("19700101000000Z", "99991231235959Z");
        let chain = [signer(validity), authority(2, always), root(always)];
        let verification = verified(&chain, moment);
        assert_eq!(
            verification == DetachedVerification::Verified,
            valid,
            "{:?} until {:?} at {moment}: {verification:?}",
            validity.from,
            validity.until
        );
    }
}

#[test]
fn a_date_that_cannot_be_read_is_invalid_and_never_left_to_another_signature() {
    for unreadable in [
        utc("2601010000Z", "491231235959Z"),
        utc("260101000000+0000", "491231235959Z"),
        utc("260101000000Z", "491332235959Z"),
        utc("260101000000Z", "490229000000Z"),
        utc("500101000000Z", "491231235959Z"),
        generalized("20260101000000.5Z", "20491231235959Z"),
        generalized("20260101000000Z", "00001231235959Z"),
        generalized("20260101000000Z", "+9991231235959Z"),
        generalized("20260101000000Z", ""),
    ] {
        let chain = [
            signer(unreadable),
            authority(2, FROM_2020_TO_2049),
            root(FROM_2020_TO_2049),
        ];
        assert_eq!(
            verified(&chain, DAY_2026),
            DetachedVerification::Invalid(
                DetachedSignatureInvalid::SignatureOrCertificateDateUnreadable
            ),
            "{:?} until {:?}",
            unreadable.from,
            unreadable.until
        );
    }
}

#[test]
fn a_renewed_authority_verifies_beside_its_expired_one_in_whatever_order() {
    let root = root(FROM_2020_TO_2049);
    let signer = signer(FROM_2020_TO_2049);
    for (older, newer) in [(2, 3), (3, 2)] {
        let certificates = [
            signer.clone(),
            authority(older, IN_2026_ONLY),
            authority(newer, FROM_2020_TO_2049),
            root.clone(),
        ];
        assert_eq!(
            verified_through(&root, &[signature_line(&certificates)], DAY_2030),
            DetachedVerification::Verified,
            "the expired authority has serial {older}"
        );
    }
}

#[test]
fn a_valid_certificate_that_did_not_sign_the_chain_does_not_hide_the_expired_one() {
    let long = FROM_2020_TO_2049;
    let root = root(long);
    let of_another_key = Issued {
        holder: "authority",
        key: &ROOT_KEY,
        serial: 4,
        issuer: "root",
        issuer_key: &ROOT_KEY,
        extensions: vec![an_authority()],
        validity: long,
    }
    .certificate();
    let not_signed_by_the_root = Issued {
        holder: "authority",
        key: &AUTHORITY_KEY,
        serial: 5,
        issuer: "root",
        issuer_key: &AUTHORITY_KEY,
        extensions: vec![an_authority()],
        validity: long,
    }
    .certificate();
    let certificates = [
        signer(long),
        authority(2, IN_2026_ONLY),
        of_another_key,
        not_signed_by_the_root,
        root.clone(),
    ];

    let why = why_out_of_date(&verified_through(
        &root,
        &[signature_line(&certificates)],
        DAY_2030,
    ));

    assert!(why.is_some_and(|why| why.contains("CN=authority,")));
}

#[test]
fn a_chain_that_ends_at_another_root_is_untrusted_whatever_its_dates() {
    let chain = [
        signer(IN_2026_ONLY),
        authority(2, IN_2026_ONLY),
        root(IN_2026_ONLY),
    ];
    for moment in [DAY_2026, DAY_2030] {
        assert_eq!(
            verified_through(b"another root", &[signature_line(&chain)], moment),
            DetachedVerification::Invalid(
                DetachedSignatureInvalid::ChainDoesNotReachTheTrustedRoot
            )
        );
    }
}

#[test]
fn a_later_line_never_replaces_one_signed_with_an_expired_certificate() {
    let long = FROM_2020_TO_2049;
    let root = root(long);
    let expired = signature_line(&[signer(IN_2026_ONLY), authority(2, long), root.clone()]);
    let valid = signature_line(&[signer(long), authority(2, long), root.clone()]);

    let verification = verified_through(&root, &[expired, valid], DAY_2030);

    assert!(why_out_of_date(&verification).is_some(), "{verification:?}");
}

#[test]
fn the_first_certificate_out_of_date_from_the_signer_up_is_named() {
    let chain = [
        signer(IN_2026_ONLY),
        authority(2, IN_2026_ONLY),
        root(IN_2026_ONLY),
    ];

    let why = why_out_of_date(&verified(&chain, DAY_2030));

    assert!(why.is_some_and(|why| why.contains("CN=signer,")));
}

#[test]
fn every_signer_must_verify_and_each_one_s_certificates_are_judged() {
    let long = FROM_2020_TO_2049;
    let root = root(long);
    let verified_by = |signers: &[u8], expired: u8| {
        let certificates = [9, 10]
            .map(|serial| {
                signer_numbered(
                    serial,
                    if serial == expired {
                        IN_2026_ONLY
                    } else {
                        long
                    },
                )
            })
            .into_iter()
            .chain([authority(2, long), root.clone()])
            .collect::<Vec<_>>();
        let line = signature_line_of(&signed_information(&certificates, signers));
        verified_through(&root, &[line], DAY_2030)
    };

    assert_eq!(verified_by(&[9, 10], 0), DetachedVerification::Verified);
    for expired in [9, 10] {
        assert!(why_out_of_date(&verified_by(&[9, 10], expired)).is_some());
    }
    assert_eq!(
        verified_by(&[9, 11], 0),
        DetachedVerification::Invalid(DetachedSignatureInvalid::ChainDoesNotReachTheTrustedRoot)
    );
    assert_eq!(
        verified_by(&[], 0),
        DetachedVerification::Invalid(DetachedSignatureInvalid::SignatureDoesNotVerify)
    );
}

#[test]
fn a_signature_for_this_level_that_cannot_be_read_is_never_left_to_another_signature() {
    let chain = [
        signer(FROM_2020_TO_2049),
        authority(2, FROM_2020_TO_2049),
        root(FROM_2020_TO_2049),
    ];
    let [_, _, root] = &chain;
    let sound = signed_information(&chain, &[9]);
    let mut cut_short = sound.clone();
    cut_short.pop();
    let trailing = [&sound[..], &[0]].concat();
    let repeated = signed_information(&[&chain[..], &chain[..1]].concat(), &[9]);
    let unreadable = [
        signature_line_of(&cut_short),
        signature_line_of(&trailing),
        signature_line_of(&repeated),
        signature_line_of(&[]),
        "230::pkcs7-pem:!".to_owned(),
    ];
    for line in unreadable {
        assert_eq!(
            verified_through(root, std::slice::from_ref(&line), DAY_2026),
            DetachedVerification::Invalid(
                DetachedSignatureInvalid::SignatureOrCertificateDateUnreadable
            ),
            "{line}"
        );
        let for_later_levels = line.replacen("230::", "235::", 1);
        assert_eq!(
            verified_through(root, &[for_later_levels, signature_line(&chain)], DAY_2026),
            DetachedVerification::Verified,
            "{line}"
        );
    }
}

#[test]
fn a_signature_file_is_read_up_to_64_kib_and_refused_beyond_before_it_is_decoded() {
    let chain = [
        signer(FROM_2020_TO_2049),
        authority(2, FROM_2020_TO_2049),
        root(FROM_2020_TO_2049),
    ];
    let [_, _, root] = &chain;
    let line = signature_line(&chain);
    let around_the_lines = "#clamsign-1.0\n#\n\n".len();
    let comment = |bytes: usize| format!("#{}", "a".repeat(bytes - around_the_lines - line.len()));

    assert_eq!(
        verified_through(root, &[comment(65_536), line.clone()], DAY_2026),
        DetachedVerification::Verified
    );
    let too_long = b"#".repeat(65_537);
    let refused = DetachedSignatureFile::new("daily-1.cvd.sign", &too_long);
    assert_eq!(
        refused,
        Err(DetachedSignatureFileTooLong {
            file: "daily-1.cvd.sign".to_owned()
        })
    );
    assert_eq!(
        refused.unwrap_err().to_string(),
        "daily-1.cvd.sign is larger than the 65536 bytes it may hold"
    );
}

fn below_the_root(holder: &str, issuer: &str) -> Vec<u8> {
    Issued {
        holder,
        key: &AUTHORITY_KEY,
        serial: 7,
        issuer,
        issuer_key: if issuer == "root" {
            &ROOT_KEY
        } else {
            &AUTHORITY_KEY
        },
        extensions: vec![an_authority()],
        validity: FROM_2020_TO_2049,
    }
    .certificate()
}

#[test]
fn a_chain_reaches_the_root_through_at_most_eight_certificates() {
    let names = ["authority", "b", "c", "d", "e", "f", "g"];
    for (between, reaches) in [(6, true), (7, false)] {
        let root = root(FROM_2020_TO_2049);
        let mut certificates = vec![signer(FROM_2020_TO_2049), root.clone()];
        let issuers = names[1..between].iter().chain([&"root"]);
        certificates.extend(
            names
                .iter()
                .zip(issuers)
                .map(|(holder, issuer)| below_the_root(holder, issuer)),
        );
        assert_eq!(certificates.len(), between + 2);
        assert_eq!(
            verified_through(&root, &[signature_line(&certificates)], DAY_2026)
                == DetachedVerification::Verified,
            reaches,
            "{between} between the signer and the root"
        );
    }
}

#[test]
fn an_issuer_that_leads_nowhere_does_not_hide_one_that_leads_to_the_root() {
    let root = root(FROM_2020_TO_2049);
    for elsewhere in [
        below_the_root("authority", "a"),
        below_the_root("authority", "zzzzzzzz"),
    ] {
        let certificates = [
            signer(FROM_2020_TO_2049),
            elsewhere,
            below_the_root("authority", "root"),
            root.clone(),
        ];
        assert_eq!(
            verified_through(&root, &[signature_line(&certificates)], DAY_2026),
            DetachedVerification::Verified
        );
    }
}
