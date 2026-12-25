#![forbid(unsafe_code)]

#[path = "../tests/modules/signature_judged_alone.rs"]
mod signature_judged_alone;

use std::error::Error;
use std::path::Path;

use debar_image::SecondsSinceTheEpoch;
use debar_matching::{CertificateUses, TrustingRule, WorkMeter};
use debar_platform::command_line::arguments;
use debar_platform::filesystem::read_file;
use signature_judged_alone::judged_alone;

const HEX: u32 = 16;

fn bytes_of(hex: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    hex.as_bytes()
        .chunks(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, HEX)?))
        .collect()
}

fn main() -> Result<(), Box<dyn Error>> {
    let given = arguments();
    let [file, subject, modulus, exponent] = given.as_slice() else {
        return Err("usage: signature_trust_cost FILE SUBJECT-DIGEST MODULUS EXPONENT\n  Judges a Windows executable under one rule that trusts the authority of that name\n  and key, all in hexadecimal, and prints the work charged for listing its certificates and for trust.".into());
    };
    let rule = TrustingRule {
        subject: bytes_of(&subject.to_string_lossy())?
            .try_into()
            .map_err(|_| "a subject digest is 20 bytes")?,
        serial: None,
        modulus: bytes_of(&modulus.to_string_lossy())?,
        exponent: u32::from_str_radix(&exponent.to_string_lossy(), HEX)?,
        uses: CertificateUses {
            code_signing: true,
            time_stamping: true,
            certificate_signing: true,
        },
        not_before: SecondsSinceTheEpoch(0),
    };
    let (listing_work, trust_work) = (WorkMeter::unlimited(), WorkMeter::unlimited());
    let trusted = judged_alone(
        read_file(Path::new(file))?,
        vec![rule],
        &listing_work,
        &trust_work,
    )
    .map_err(|error| format!("{error:?}"))?;
    println!(
        "{} units for listing, {} for trust, {}",
        listing_work.spent(),
        trust_work.spent(),
        if trusted { "trusted" } else { "not trusted" }
    );
    Ok(())
}
