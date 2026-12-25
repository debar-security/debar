use std::ops::Range;

use num_bigint::BigUint;

use super::{
    DATA_CONTENT_ARCS, RSA_ENCRYPTION_ARCS, SHA256_ARCS, SHA256_WITH_RSA_ARCS, algorithm,
    bit_string, clamsign, object_identifier, positive_integer, signed_by, tagged,
};

const MOST_MEMBERS_READ: usize = 16;
const PRIMITIVE_CERTIFICATES: u8 = 0x80;
const CERTIFICATES: u8 = 0xa0;
const SET: u8 = 0x31;
const BASIC_CONSTRAINTS_ARCS: [u8; 3] = [0x55, 0x1d, 0x13];
const LARGEST_KEY_BITS: usize = 8_192;
const FROM_THE_NEXT_POWER_OF_TWO_DOWN_TO_A_PRIME: u32 = 2_439;

pub struct CostlySignature {
    pub shape: &'static str,
    pub file: Vec<u8>,
}

pub fn costly_detached_signatures(container: &[u8]) -> Vec<CostlySignature> {
    let long_set = last_first(0..4_000, another_form_of_certificate);
    let largest_names = last_first(0..MOST_MEMBERS_READ, certificate_of_a_large_name);
    [
        ("no certificate", with_certificates(CERTIFICATES, &[])),
        ("a long set", with_certificates(CERTIFICATES, &long_set)),
        (
            "a long set tagged as one value",
            with_certificates(PRIMITIVE_CERTIFICATES, &long_set),
        ),
        (
            "as many certificates as are read, of large names",
            with_certificates(CERTIFICATES, &largest_names),
        ),
        (
            "as many signers as are read, of large names",
            by_signers_of_large_names(),
        ),
        (
            "as many certificates as are read, of the largest keys",
            by_a_chain_of_the_largest_keys_to_no_trusted_root(container),
        ),
    ]
    .map(|(shape, file)| CostlySignature { shape, file })
    .into()
}

fn numbered(number: usize) -> [u8; 2] {
    let number = u16::try_from(number).unwrap();
    [
        u8::try_from(number >> 7).unwrap() | 0x80,
        u8::try_from(number & 0x7f).unwrap(),
    ]
}

fn last_first(members: Range<usize>, member: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    members.rev().flat_map(member).collect()
}

fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    tagged(0x30, &parts.concat())
}

fn identified_null(number: usize) -> Vec<u8> {
    let arcs = [&[0x2a][..], &numbered(number)].concat();
    sequence(&[object_identifier(&arcs), tagged(0x05, &[])])
}

fn another_form_of_certificate(number: usize) -> Vec<u8> {
    tagged(0xa3, &identified_null(number))
}

fn large_name() -> Vec<u8> {
    let part_of_the_name = tagged(SET, &last_first(0..MOST_MEMBERS_READ, identified_null));
    sequence(&[part_of_the_name.repeat(18)])
}

fn unsigned_certificate(serial: &[u8], issuer: Vec<u8>, key: &[u8], extensions: &[u8]) -> Vec<u8> {
    let validity = [
        tagged(0x17, b"250101000000Z"),
        tagged(0x17, b"491231000000Z"),
    ];
    sequence(&[
        tagged(0xa0, &positive_integer(&[0x02])),
        positive_integer(serial),
        algorithm(&SHA256_WITH_RSA_ARCS),
        issuer,
        sequence(&validity),
        sequence(&[]),
        sequence(&[algorithm(&RSA_ENCRYPTION_ARCS), bit_string(key)]),
        extensions.to_vec(),
    ])
}

fn certificate(to_be_signed: Vec<u8>, signature: &[u8]) -> Vec<u8> {
    sequence(&[
        to_be_signed,
        algorithm(&SHA256_WITH_RSA_ARCS),
        bit_string(signature),
    ])
}

fn certificate_of_a_large_name(number: usize) -> Vec<u8> {
    let to_be_signed = unsigned_certificate(&[0x01], large_name(), &[], &[]);
    certificate(to_be_signed, &numbered(number))
}

fn with_certificates(tag: u8, certificates: &[u8]) -> Vec<u8> {
    clamsign(
        &[
            positive_integer(&[0x01]),
            tagged(SET, &[]),
            sequence(&[object_identifier(&DATA_CONTENT_ARCS)]),
            tagged(tag, certificates),
            tagged(SET, &[]),
        ]
        .concat(),
    )
}

fn by_signers_of_large_names() -> Vec<u8> {
    let signer = |number: usize| {
        sequence(&[
            positive_integer(&[0x01]),
            sequence(&[large_name(), positive_integer(&numbered(number))]),
            algorithm(&SHA256_ARCS),
            algorithm(&RSA_ENCRYPTION_ARCS),
            tagged(0x04, &[]),
        ])
    };
    clamsign(
        &[
            positive_integer(&[0x01]),
            tagged(SET, &[]),
            sequence(&[object_identifier(&DATA_CONTENT_ARCS)]),
            tagged(SET, &last_first(0..MOST_MEMBERS_READ, signer)),
        ]
        .concat(),
    )
}

fn by_a_chain_of_the_largest_keys_to_no_trusted_root(container: &[u8]) -> Vec<u8> {
    let modulus = (BigUint::from(1u32) << LARGEST_KEY_BITS)
        - BigUint::from(FROM_THE_NEXT_POWER_OF_TWO_DOWN_TO_A_PRIME);
    let keys: Vec<LargestKey> = (0..=u32::MAX)
        .rev()
        .step_by(2)
        .filter_map(|exponent| LargestKey::of(&modulus, exponent))
        .take(MOST_MEMBERS_READ + 1)
        .collect();
    let certificates: Vec<u8> = keys
        .windows(2)
        .zip(1u8..)
        .flat_map(|(holder_and_issuer, serial)| {
            holder_and_issuer[0].certified_by(&holder_and_issuer[1], serial)
        })
        .collect();
    let signer = [sequence(&[]), positive_integer(&[0x01])].concat();
    signed_by(&signer, &certificates, container, |attributes| {
        keys[0].signs(attributes)
    })
}

struct LargestKey {
    modulus: BigUint,
    exponent: u32,
    private_exponent: BigUint,
}

impl LargestKey {
    fn of(modulus: &BigUint, exponent: u32) -> Option<Self> {
        Some(Self {
            modulus: modulus.clone(),
            exponent,
            private_exponent: BigUint::from(exponent).modinv(&(modulus - 1u32))?,
        })
    }

    fn signs(&self, message: &[u8]) -> Vec<u8> {
        let digest = <sha2::Sha256 as sha2::Digest>::digest(message);
        let digest_information =
            sequence(&[algorithm(&SHA256_ARCS), tagged(0x04, digest.as_slice())]);
        let bytes = LARGEST_KEY_BITS / 8;
        let mut block = vec![0x00, 0x01];
        block.resize(bytes - digest_information.len() - 1, 0xff);
        block.push(0x00);
        block.extend_from_slice(&digest_information);
        let signature = BigUint::from_bytes_be(&block)
            .modpow(&self.private_exponent, &self.modulus)
            .to_bytes_be();
        [vec![0x00; bytes - signature.len()], signature].concat()
    }

    fn certified_by(&self, issuer: &Self, serial: u8) -> Vec<u8> {
        let key = sequence(&[
            positive_integer(&self.modulus.to_bytes_be()),
            positive_integer(&self.exponent.to_be_bytes()),
        ]);
        let authority = sequence(&[
            object_identifier(&BASIC_CONSTRAINTS_ARCS),
            tagged(0x04, &sequence(&[tagged(0x01, &[0xff])])),
        ]);
        let extensions = tagged(0xa3, &sequence(&[authority]));
        let to_be_signed = unsigned_certificate(&[serial], sequence(&[]), &key, &extensions);
        let signature = issuer.signs(&to_be_signed);
        certificate(to_be_signed, &signature)
    }
}
