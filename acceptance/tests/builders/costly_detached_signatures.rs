use std::ops::Range;

use num_bigint::BigUint;

use super::{
    DATA_CONTENT_ARCS, RSA_ENCRYPTION_ARCS, SHA256_ARCS, SHA256_WITH_RSA_ARCS, algorithm,
    bit_string, clamsign, object_identifier, positive_integer, signed_by, tagged,
};

const NAMES_OF_AS_MANY_PARTS_AS_FIT: &str =
    "as many certificates as are read, their names of as many parts as fit";
const MOST_MEMBERS_READ: usize = 16;
const PARTS_OF_A_NAME_AS_MOST_VALUES_ARE_READ: usize = 25;
const PARTS_OF_A_NAME_AS_THE_FILE_HAS_ROOM_FOR: usize = 260;
const BYTES_THAT_FILL_THE_FILE: usize = 2_550;
const CERTIFICATES_AT_EACH_LEVEL_OF_A_CHAIN: [usize; 9] = [1, 1, 2, 2, 2, 2, 2, 2, 2];
const PRIMITIVE_CERTIFICATES: u8 = 0x80;
const CERTIFICATES: u8 = 0xa0;
const SET: u8 = 0x31;
const BASIC_CONSTRAINTS_ARCS: [u8; 3] = [0x55, 0x1d, 0x13];
const COMMON_NAME_ARCS: [u8; 3] = [0x55, 0x04, 0x03];
const LARGEST_KEY_BITS: usize = 8_192;
const FROM_THE_NEXT_POWER_OF_TWO_DOWN_TO_A_PRIME: u32 = 2_439;

pub struct CostlySignature {
    pub shape: &'static str,
    pub refused_for: &'static str,
    pub file: Vec<u8>,
}

pub fn costly_detached_signatures(container: &[u8]) -> Vec<CostlySignature> {
    let long_set = last_first(0..4_000, another_form_of_certificate);
    let names_of = |parts: Vec<Vec<u8>>| {
        let name = sequence(&parts);
        last_first(0..MOST_MEMBERS_READ, |number| {
            certificate_named(&name, number)
        })
    };
    let large_names = names_of(large_name());
    let names_of_many_parts = names_of(parts_of_one_attribute(
        PARTS_OF_A_NAME_AS_MOST_VALUES_ARE_READ,
    ));
    let names_of_the_most_parts = names_of(vec![
        tagged(SET, &attribute_of(&[])).repeat(PARTS_OF_A_NAME_AS_THE_FILE_HAS_ROOM_FOR),
    ]);
    [
        ("no certificate", with_certificates(CERTIFICATES, &[])),
        ("a long set", with_certificates(CERTIFICATES, &long_set)),
        (
            "a long set tagged as one value",
            with_certificates(PRIMITIVE_CERTIFICATES, &long_set),
        ),
        (
            NAMES_OF_AS_MANY_PARTS_AS_FIT,
            with_certificates(CERTIFICATES, &names_of_the_most_parts),
        ),
        (
            "as many certificates and values as are read, a name's parts of one attribute",
            with_certificates(CERTIFICATES, &names_of_many_parts),
        ),
        (
            "as many certificates and values as are read, a name's parts of many attributes",
            with_certificates(CERTIFICATES, &large_names),
        ),
        (
            "as many signers and values as are read",
            by_signers_named(&sequence(&parts_of_one_attribute(
                PARTS_OF_A_NAME_AS_MOST_VALUES_ARE_READ,
            ))),
        ),
        (
            "as many certificates as are read, of the largest keys, two to a level of the chain",
            by_two_certificates_a_level_to_no_trusted_root(container),
        ),
    ]
    .map(|(shape, file)| CostlySignature {
        shape,
        refused_for: if shape == NAMES_OF_AS_MANY_PARTS_AS_FIT {
            "MoreValuesThan { most: 2048 }"
        } else {
            "the detached signature is invalid"
        },
        file,
    })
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

fn attribute_of(value: &[u8]) -> Vec<u8> {
    sequence(&[object_identifier(&COMMON_NAME_ARCS), tagged(0x04, value)])
}

fn filling_the_file(mut parts: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let filling = attribute_of(&[0x61; BYTES_THAT_FILL_THE_FILE]);
    parts.push(tagged(SET, &filling));
    parts
}

fn parts_of_one_attribute(parts: usize) -> Vec<Vec<u8>> {
    filling_the_file(vec![tagged(SET, &attribute_of(&[])); parts - 1])
}

fn large_name() -> Vec<Vec<u8>> {
    let part_of_the_name = tagged(SET, &last_first(0..MOST_MEMBERS_READ, identified_null));
    filling_the_file(vec![part_of_the_name; 2])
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

fn certificate_named(name: &[u8], number: usize) -> Vec<u8> {
    let to_be_signed = unsigned_certificate(&[0x01], name.to_vec(), &[], &[]);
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

fn by_signers_named(name: &[u8]) -> Vec<u8> {
    let signer = |number: usize| {
        sequence(&[
            positive_integer(&[0x01]),
            sequence(&[name.to_vec(), positive_integer(&numbered(number))]),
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

fn by_two_certificates_a_level_to_no_trusted_root(container: &[u8]) -> Vec<u8> {
    let modulus = (BigUint::from(1u32) << LARGEST_KEY_BITS)
        - BigUint::from(FROM_THE_NEXT_POWER_OF_TWO_DOWN_TO_A_PRIME);
    let keys: Vec<LargestKey> = (0..=u32::MAX)
        .rev()
        .step_by(2)
        .filter_map(|exponent| LargestKey::of(&modulus, exponent))
        .take(CERTIFICATES_AT_EACH_LEVEL_OF_A_CHAIN.len() + 1)
        .collect();
    let mut serials = 1u8..;
    let mut certificates = Vec::new();
    let holders_and_issuers = keys.iter().zip(keys.iter().skip(1));
    for ((holder, issuer), held) in holders_and_issuers.zip(CERTIFICATES_AT_EACH_LEVEL_OF_A_CHAIN) {
        for (left, serial) in (0..held).rev().zip(&mut serials) {
            let to_be_signed = holder.certificate_to_be_signed(serial);
            let signature = if left == 0 {
                issuer.signs(&to_be_signed)
            } else {
                vec![0x55; LARGEST_KEY_BITS / 8]
            };
            certificates.extend(certificate(to_be_signed, &signature));
        }
    }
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

    fn certificate_to_be_signed(&self, serial: u8) -> Vec<u8> {
        let key = sequence(&[
            positive_integer(&self.modulus.to_bytes_be()),
            positive_integer(&self.exponent.to_be_bytes()),
        ]);
        let authority = sequence(&[
            object_identifier(&BASIC_CONSTRAINTS_ARCS),
            tagged(0x04, &sequence(&[tagged(0x01, &[0xff])])),
        ]);
        let extensions = tagged(0xa3, &sequence(&[authority]));
        unsigned_certificate(&[serial], sequence(&[]), &key, &extensions)
    }
}
