#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::Command;

use acceptance::authenticode_signing::{
    CODE_SIGNING, DIGITAL_SIGNATURE, INTERMEDIATE_KEY, KEY_CERTIFICATE_SIGNING, LEAF_KEY, ROOT_KEY,
    Signing, basic_constraints, extended_key_usage, key_usage, signed_certificate,
};
use acceptance::signed_executable::{
    Certificate, SignedData, UTC_TIME, executable_signed_by, name_contents, unsigned_executable,
};
use acceptance::{
    ScratchDirectory, instruction_counter, lowercase_hex, run, scratch_directory, target_directory,
    workspace_root, write_file,
};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};

const LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 10;
const MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK: u64 = 70;
const AUTHORITY: &str = "Debar Test Root";
const BITS_OF_A_BYTE: usize = 8;
const WHILE_THE_AUTHORITY_IS_VALID: &str = "200101000000Z";
const BEFORE_THE_AUTHORITY_IS_VALID: &str = "100101000000Z";
const FERMAT_FOUR: &[u8] = &[0x01, 0x00, 0x01];

#[derive(Clone)]
struct Authority {
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

impl Authority {
    fn of_bits(bits: usize, exponent: &[u8]) -> Self {
        let mut modulus: Vec<u8> = (0u8..)
            .flat_map(|block| Sha256::digest([block]).to_vec())
            .take(bits / BITS_OF_A_BYTE)
            .collect();
        modulus[0] |= 0x80;
        *modulus.last_mut().unwrap() |= 1;
        Self {
            modulus,
            exponent: exponent.to_vec(),
        }
    }

    fn with_an_even_modulus(mut self) -> Self {
        *self.modulus.last_mut().unwrap() &= 0xfe;
        self
    }

    fn renewed(&self, times: usize) -> Vec<Certificate> {
        (0..times)
            .map(|renewal| {
                let mut certificate = Certificate::named(AUTHORITY, 0);
                certificate.modulus = [&[0], &self.modulus[..]].concat();
                certificate.exponent = positive_integer(&self.exponent);
                certificate.serial = vec![1, u8::try_from(renewal).unwrap()];
                certificate.extensions = Some(vec![
                    basic_constraints(true),
                    key_usage(KEY_CERTIFICATE_SIGNING),
                ]);
                certificate
            })
            .collect()
    }
}

fn positive_integer(magnitude: &[u8]) -> Vec<u8> {
    if magnitude[0] >= 0x80 {
        [&[0], magnitude].concat()
    } else {
        magnitude.to_vec()
    }
}

struct Embedded {
    renewals: usize,
    not_before: &'static str,
}

fn certificates_no_authority_signed(
    count: usize,
    signature_bytes: usize,
    not_before: &'static str,
) -> Vec<Certificate> {
    (0..count)
        .map(|number| {
            let mut certificate =
                Certificate::named(&format!("Unsigned {number}"), u8::try_from(number).unwrap());
            AUTHORITY.clone_into(&mut certificate.issuer);
            certificate.not_before = (UTC_TIME, not_before);
            certificate.length_of_a_signature_by_no_key = signature_bytes;
            certificate
        })
        .collect()
}

fn executable_embedding(certificates: &[Certificate]) -> Vec<u8> {
    executable_signed_by(
        SignedData::embedding(&certificates.iter().collect::<Vec<_>>()),
        &Signing::by(certificates.last().unwrap(), LEAF_KEY),
        unsigned_executable(),
    )
}

fn cost_example() -> PathBuf {
    run(Command::new(option_env!("CARGO").unwrap_or("cargo"))
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "debar-formats",
            "--example",
            "signature_trust_cost",
        ])
        .current_dir(workspace_root()))
    .unwrap();
    target_directory()
        .join("release")
        .join("examples")
        .join("signature_trust_cost")
}

struct Judged {
    units_for_listing: u64,
    units_for_trust: u64,
    trusted: bool,
}

struct Judging {
    directory: ScratchDirectory,
    example: PathBuf,
}

impl Judging {
    fn into(directory: &str) -> Self {
        Self {
            directory: scratch_directory(directory).unwrap(),
            example: cost_example(),
        }
    }

    fn written(&self, executables: &[Vec<u8>]) -> Vec<PathBuf> {
        executables
            .iter()
            .enumerate()
            .map(|(number, executable)| {
                let input = self.directory.join(format!("signed-executable-{number}"));
                write_file(&input, executable).unwrap();
                input
            })
            .collect()
    }

    fn judged_by(mut judge: Command, inputs: &[PathBuf], authority: &Authority) -> Judged {
        let printed = run(judge
            .arg(lowercase_hex(&Sha1::digest(name_contents(AUTHORITY))))
            .arg(lowercase_hex(&authority.modulus))
            .arg(lowercase_hex(&authority.exponent))
            .args(inputs))
        .unwrap();
        let printed = String::from_utf8(printed).unwrap();
        let (units_for_listing, judged) =
            printed.trim().split_once(" units for listing, ").unwrap();
        let (units_for_trust, judgement) = judged.split_once(" for trust, ").unwrap();
        Judged {
            units_for_listing: units_for_listing.parse().unwrap(),
            units_for_trust: units_for_trust.parse().unwrap(),
            trusted: judgement == "trusted",
        }
    }

    fn judged(&self, executables: &[Vec<u8>], authority: &Authority) -> Judged {
        Self::judged_by(
            Command::new(&self.example),
            &self.written(executables),
            authority,
        )
    }

    fn counted(&self, executables: &[Vec<u8>], authority: &Authority) -> (u64, u64) {
        let profile = self.directory.join("callgrind.out");
        let mut counting = instruction_counter("callgrind");
        counting
            .arg(format!("--callgrind-out-file={}", profile.display()))
            .arg(&self.example);
        let judged = Self::judged_by(counting, &self.written(executables), authority);
        let instructions = std::fs::read_to_string(&profile)
            .unwrap()
            .lines()
            .find_map(|line| {
                line.strip_prefix("summary:")
                    .or_else(|| line.strip_prefix("totals:"))
            })
            .and_then(|count| count.trim().parse().ok())
            .unwrap();
        (
            instructions,
            judged.units_for_listing + judged.units_for_trust,
        )
    }
}

#[test]
fn judging_a_signature_is_charged_what_it_costs() {
    let judging = Judging::into("signature-trust-cost");
    let mut mischarged = Vec::new();
    let key = |bits: usize| Authority::of_bits(bits, FERMAT_FOUR);
    let key_raised_to = |exponent: &[u8]| Authority::of_bits(4096, exponent);
    let longest = [0xff; 4];
    let beside = |renewals: usize| Embedded {
        renewals,
        not_before: WHILE_THE_AUTHORITY_IS_VALID,
    };
    for (what, authority, embedded) in [
        ("keys of 1024 bits", key(1024), beside(0)),
        ("keys of 2048 bits", key(2048), beside(0)),
        ("keys of 3072 bits", key(3072), beside(0)),
        ("keys of 4096 bits", key(4096), beside(0)),
        ("the smallest exponent", key_raised_to(&[3]), beside(0)),
        ("the longest exponent", key_raised_to(&longest), beside(0)),
        (
            "an even modulus",
            key_raised_to(&longest).with_an_even_modulus(),
            beside(0),
        ),
        ("an authority embedded eight times", key(4096), beside(8)),
        (
            "an authority embedded a hundred times",
            key(4096),
            beside(100),
        ),
        (
            "certificates older than each authority beside them",
            key(4096),
            Embedded {
                renewals: 200,
                not_before: BEFORE_THE_AUTHORITY_IS_VALID,
            },
        ),
    ] {
        let embedding = |count: usize| {
            executable_embedding(
                &[
                    authority.renewed(embedded.renewals),
                    certificates_no_authority_signed(
                        count,
                        authority.modulus.len(),
                        embedded.not_before,
                    ),
                ]
                .concat(),
            )
        };
        let (from, to) = (
            judging.counted(&[embedding(8)], &authority),
            judging.counted(&[embedding(16)], &authority),
        );
        let units = to.1.saturating_sub(from.1).max(1);
        let per_unit = to.0.saturating_sub(from.0) / units;
        println!("{what}: {per_unit} instructions a unit of work, {units} units");
        if !(LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK)
            .contains(&per_unit)
        {
            mischarged.push(format!("{what}: {per_unit}"));
        }
    }
    assert!(mischarged.is_empty(), "{mischarged:#?}");
}

#[test]
fn judging_the_same_signatures_again_in_a_scan_is_charged_what_it_costs() {
    let judging = Judging::into("signature-trust-cost-again");
    let authority = Authority::of_bits(4096, FERMAT_FOUR);
    let embedding = executable_embedding(&certificates_no_authority_signed(
        8,
        authority.modulus.len(),
        WHILE_THE_AUTHORITY_IS_VALID,
    ));
    let judged_times = |times: usize| judging.counted(&vec![embedding.clone(); times], &authority);
    let (from, to) = (judged_times(8), judged_times(16));
    let per_unit = (to.0 - from.0) / (to.1 - from.1);
    println!("signatures judged again: {per_unit} instructions a unit of work");
    assert!(
        (LEAST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK..=MOST_INSTRUCTIONS_FOR_A_UNIT_OF_WORK)
            .contains(&per_unit),
        "{per_unit}"
    );
}

#[test]
fn an_authority_s_key_is_tried_once_on_a_certificate_however_often_the_authority_is_embedded() {
    let judging = Judging::into("signature-trust-tries");
    let authority = Authority::of_bits(4096, FERMAT_FOUR);
    let units = |renewals: usize, certificates: usize| {
        judging
            .judged(
                &[executable_embedding(
                    &[
                        authority.renewed(renewals),
                        certificates_no_authority_signed(
                            certificates,
                            authority.modulus.len(),
                            WHILE_THE_AUTHORITY_IS_VALID,
                        ),
                    ]
                    .concat(),
                )],
                &authority,
            )
            .units_for_trust
    };
    let for_a_certificate_beside = |renewals: usize| units(renewals, 2) - units(renewals, 1);
    let (once, eight_times) = (for_a_certificate_beside(1), for_a_certificate_beside(8));
    assert!(
        eight_times < 2 * once,
        "a certificate costs {once} units beside its authority embedded once and {eight_times} beside eight"
    );
}

fn root_authority() -> Authority {
    Authority {
        modulus: ROOT_KEY.modulus_integer()[1..].to_vec(),
        exponent: FERMAT_FOUR.to_vec(),
    }
}

#[test]
fn a_chain_listed_against_its_order_beside_certificates_of_no_authority_is_trusted() {
    let judging = Judging::into("signature-trust-chain");
    let issuing = || vec![basic_constraints(true), key_usage(KEY_CERTIFICATE_SIGNING)];
    let intermediate = signed_certificate(
        "Debar Test Intermediate",
        AUTHORITY,
        INTERMEDIATE_KEY,
        ROOT_KEY,
        issuing(),
    );
    let mut renewed = intermediate.clone();
    renewed.not_after = (UTC_TIME, "310101000000Z");
    let leaf = signed_certificate(
        "Debar Test Signer",
        "Debar Test Intermediate",
        LEAF_KEY,
        INTERMEDIATE_KEY,
        vec![
            basic_constraints(false),
            key_usage(DIGITAL_SIGNATURE),
            extended_key_usage(&[CODE_SIGNING]),
        ],
    );
    let mut certificates = certificates_no_authority_signed(4, 128, WHILE_THE_AUTHORITY_IS_VALID);
    certificates.extend([intermediate, renewed, leaf]);
    let executable = |certificates: &[Certificate]| {
        executable_signed_by(
            SignedData::embedding(&certificates.iter().collect::<Vec<_>>()),
            &Signing::by(
                certificates
                    .iter()
                    .find(|certificate| certificate.subject == "Debar Test Signer")
                    .unwrap(),
                LEAF_KEY,
            ),
            unsigned_executable(),
        )
    };
    assert!(
        judging
            .judged(&[executable(&certificates)], &root_authority())
            .trusted,
        "authorities first"
    );
    certificates.reverse();
    assert!(
        judging
            .judged(&[executable(&certificates)], &root_authority())
            .trusted,
        "the signer first"
    );
}
