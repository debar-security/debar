use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use debar_image::{CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust};

use crate::ignore_list::hex_value;
use crate::name_classes::indicator_named;
use crate::numbers::{leading_number, outside_the_functionality_level, whole_number};

const COMMENT_MARK: u8 = b'#';
const SEPARATOR: u8 = b';';
const FEWEST_FIELDS: usize = 11;
const MOST_FIELDS: usize = 13;
const IDENTIFIER_HEX_LENGTH: usize = 40;
const UNCOMPARED_SERIAL_BYTE: u8 = 0xCA;
const RULE_EXPONENT: u32 = 65_537;
const UNNAMED_RULE: &str = "(unnamed CRB rule)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MalformedCertificateLine {
    FieldCount(usize),
    LowestLevelNotANumber,
    HighestLevelNotANumber,
    TrustNotOneOrZero,
    SerialLength,
    SerialNotHexadecimal,
    SubjectLength,
    SubjectNotHexadecimal,
    PublicKeyNotHexadecimal,
    CodeSigningNotOneOrZero,
    TimeStampingNotOneOrZero,
    CertificateSigningNotOneOrZero,
}

impl fmt::Display for MalformedCertificateLine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldCount(count) => write!(formatter, "{count} fields, not 11 to 13"),
            Self::LowestLevelNotANumber => formatter.write_str("the lowest level is not a number"),
            Self::HighestLevelNotANumber => {
                formatter.write_str("the highest level is not a number")
            }
            Self::TrustNotOneOrZero => formatter.write_str("the trust field is neither 1 nor 0"),
            Self::SerialLength => formatter.write_str("the serial is not 40 hexadecimal digits"),
            Self::SerialNotHexadecimal => formatter.write_str("the serial is not hexadecimal"),
            Self::SubjectLength => formatter.write_str("the subject is not 40 hexadecimal digits"),
            Self::SubjectNotHexadecimal => formatter.write_str("the subject is not hexadecimal"),
            Self::PublicKeyNotHexadecimal => {
                formatter.write_str("the public key does not start with a hexadecimal digit")
            }
            Self::CodeSigningNotOneOrZero => {
                formatter.write_str("the code-signing field is neither 1 nor 0")
            }
            Self::TimeStampingNotOneOrZero => {
                formatter.write_str("the time-stamping field is neither 1 nor 0")
            }
            Self::CertificateSigningNotOneOrZero => {
                formatter.write_str("the certificate-signing field is neither 1 nor 0")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadCertificateLine {
    Comment,
    OutsideFunctionalityLevel,
    Rule(CertificateRule),
}

#[derive(Default)]
pub struct CertificateFile {
    serial_ignored_from_here: bool,
    not_before: i64,
}

impl CertificateFile {
    pub fn read_line(
        &mut self,
        line_without_ending: &[u8],
    ) -> Result<ReadCertificateLine, MalformedCertificateLine> {
        if line_without_ending.first() == Some(&COMMENT_MARK) || line_without_ending.is_empty() {
            return Ok(ReadCertificateLine::Comment);
        }
        let fields: Vec<&[u8]> = line_without_ending
            .split(|byte| *byte == SEPARATOR)
            .collect();
        if !(FEWEST_FIELDS..=MOST_FIELDS).contains(&fields.len()) {
            return Err(MalformedCertificateLine::FieldCount(fields.len()));
        }
        let field = |index: usize| fields.get(index).copied().unwrap_or_default();
        if fields.len() > FEWEST_FIELDS {
            let lowest =
                whole_number(field(11)).ok_or(MalformedCertificateLine::LowestLevelNotANumber)?;
            if outside_the_functionality_level(Some(lowest), None) {
                return Ok(ReadCertificateLine::OutsideFunctionalityLevel);
            }
        }
        if fields.len() == MOST_FIELDS {
            let highest =
                whole_number(field(12)).ok_or(MalformedCertificateLine::HighestLevelNotANumber)?;
            if outside_the_functionality_level(None, Some(highest)) {
                return Ok(ReadCertificateLine::OutsideFunctionalityLevel);
            }
        }
        let trust = match field(1).first() {
            Some(b'1') => CertificateTrust::Trusted,
            Some(b'0') => CertificateTrust::Blocked,
            _ => return Err(MalformedCertificateLine::TrustNotOneOrZero),
        };
        let serial = if field(3).is_empty() {
            self.serial_ignored_from_here = true;
            [UNCOMPARED_SERIAL_BYTE; CERTIFICATE_KEY_IDENTIFIER_LENGTH]
        } else {
            identifier(
                field(3),
                MalformedCertificateLine::SerialLength,
                MalformedCertificateLine::SerialNotHexadecimal,
            )?
        };
        let subject = identifier(
            field(2),
            MalformedCertificateLine::SubjectLength,
            MalformedCertificateLine::SubjectNotHexadecimal,
        )?;
        let modulus = leading_hexadecimal_number(field(4))
            .ok_or(MalformedCertificateLine::PublicKeyNotHexadecimal)?;
        let sign_flag = |index: usize, malformed| match field(index).first() {
            Some(b'1') => Ok(true),
            Some(b'0') => Ok(false),
            _ => Err(malformed),
        };
        let code_signing = sign_flag(6, MalformedCertificateLine::CodeSigningNotOneOrZero)?;
        let time_stamping = sign_flag(7, MalformedCertificateLine::TimeStampingNotOneOrZero)?;
        let certificate_signing =
            sign_flag(8, MalformedCertificateLine::CertificateSigningNotOneOrZero)?;
        let name = field(0);
        if !field(9).is_empty() {
            self.not_before = i64::from(leading_number(field(9)).cast_signed());
        }
        let reported_name = if name.is_empty() {
            UNNAMED_RULE.to_owned()
        } else {
            String::from_utf8_lossy(name).into_owned()
        };
        Ok(ReadCertificateLine::Rule(CertificateRule {
            indicator: indicator_named(&reported_name),
            reported_name,
            trust,
            subject,
            serial,
            compares_serial: !self.serial_ignored_from_here,
            modulus,
            exponent: RULE_EXPONENT,
            code_signing,
            time_stamping,
            certificate_signing,
            not_before: self.not_before,
        }))
    }
}

#[derive(Default)]
pub struct CertificateRulesInForce {
    rules: Vec<CertificateRule>,
    blocked: BTreeSet<JudgedCertificate>,
    trusted: BTreeMap<JudgedCertificate, Vec<TrustGranted>>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct JudgedCertificate {
    subject: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
    modulus: Vec<u8>,
    exponent: Option<u32>,
    serial: Option<[u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH]>,
}

#[derive(Clone, Copy)]
struct TrustGranted {
    uses: [bool; 3],
    not_before: i64,
}

impl TrustGranted {
    fn by(rule: &CertificateRule) -> Self {
        Self {
            uses: [
                rule.code_signing,
                rule.time_stamping,
                rule.certificate_signing,
            ],
            not_before: rule.not_before,
        }
    }

    fn covers(&self, other: &Self) -> bool {
        self.not_before <= other.not_before
            && self
                .uses
                .iter()
                .zip(other.uses)
                .all(|(granted, asked)| *granted || !asked)
    }
}

impl CertificateRulesInForce {
    pub fn add_unless_repeated(&mut self, rule: CertificateRule) -> bool {
        let judged = |exponent, serial| JudgedCertificate {
            subject: rule.subject,
            modulus: rule.modulus.clone(),
            exponent,
            serial,
        };
        let compared_serial = rule.compares_serial.then_some(rule.serial);
        match rule.trust {
            CertificateTrust::Blocked => {
                if self.blocked.contains(&judged(None, None))
                    || self.blocked.contains(&judged(None, Some(rule.serial)))
                {
                    return false;
                }
                self.blocked.insert(judged(None, compared_serial));
            }
            CertificateTrust::Trusted => {
                let granted = self
                    .trusted
                    .entry(judged(Some(rule.exponent), compared_serial))
                    .or_default();
                let trust = TrustGranted::by(&rule);
                if granted.iter().any(|earlier| earlier.covers(&trust)) {
                    return false;
                }
                granted.retain(|earlier| !trust.covers(earlier));
                granted.push(trust);
            }
        }
        self.rules.push(rule);
        true
    }

    pub fn rules(&self) -> &[CertificateRule] {
        &self.rules
    }

    pub fn into_rules(self) -> Vec<CertificateRule> {
        self.rules
    }
}

fn identifier(
    text: &[u8],
    wrong_length: MalformedCertificateLine,
    not_hexadecimal: MalformedCertificateLine,
) -> Result<[u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH], MalformedCertificateLine> {
    if text.len() != IDENTIFIER_HEX_LENGTH {
        return Err(wrong_length);
    }
    let mut bytes = [0u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH];
    let (pairs, _) = text.as_chunks::<2>();
    for (slot, [high, low]) in bytes.iter_mut().zip(pairs) {
        *slot = hex_value(*high)
            .zip(hex_value(*low))
            .map(|(high, low)| high.wrapping_shl(4) | low)
            .ok_or(not_hexadecimal)?;
    }
    Ok(bytes)
}

fn leading_hexadecimal_number(text: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .iter()
        .map_while(|byte| hex_value(*byte))
        .skip_while(|digit| *digit == 0)
        .collect();
    if !text.first().is_some_and(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut bytes = Vec::with_capacity(digits.len().div_ceil(2));
    let mut digits = digits.as_slice();
    if digits.len() % 2 == 1 {
        let (first, rest) = digits.split_first()?;
        bytes.push(*first);
        digits = rest;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    for [high, low] in pairs {
        bytes.push(high.wrapping_shl(4) | low);
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_date_is_a_signed_number_and_whatever_follows_it_is_left() {
        for (date, not_before) in [
            ("5", 5),
            ("-5", -5),
            (" +5x", 5),
            ("4294967291", -5),
            ("x", 0),
        ] {
            let line = format!(
                "R;1;{};;{};;1;1;1;{date};;",
                "ab".repeat(20),
                "cd".repeat(8)
            );
            let read = CertificateFile::default().read_line(line.as_bytes());
            assert!(
                matches!(&read, Ok(ReadCertificateLine::Rule(rule)) if rule.not_before == not_before),
                "{date}: {read:?}"
            );
        }
    }

    fn rule(trust: u8, subject: u8, serial: Option<u8>, uses: &str, not_before: i64) -> String {
        let serial = serial.map_or_else(String::new, |byte| format!("{byte:02x}").repeat(20));
        format!(
            "R;{trust};{};{serial};{};010001;{uses};{not_before};;",
            format!("{subject:02x}").repeat(20),
            "cd".repeat(8)
        )
    }

    fn are_in_force(lines: &[String]) -> Vec<bool> {
        let mut in_force = CertificateRulesInForce::default();
        lines
            .iter()
            .map(
                |line| match CertificateFile::default().read_line(line.as_bytes()) {
                    Ok(ReadCertificateLine::Rule(rule)) => in_force.add_unless_repeated(rule),
                    other => panic!("{line}: {other:?}"),
                },
            )
            .collect()
    }

    #[test]
    fn a_block_repeats_only_one_of_its_subject_that_covers_its_serial() {
        let blocked = |subject, serial| rule(0, subject, serial, "1;1;1", 0);
        for (lines, in_force) in [
            ([blocked(1, None), blocked(1, None)], [true, false]),
            ([blocked(1, None), blocked(1, Some(7))], [true, false]),
            ([blocked(1, Some(7)), blocked(1, Some(7))], [true, false]),
            ([blocked(1, Some(7)), blocked(1, Some(8))], [true, true]),
            ([blocked(1, Some(7)), blocked(1, None)], [true, true]),
            ([blocked(1, None), blocked(2, None)], [true, true]),
            (
                [blocked(1, None), rule(1, 1, None, "1;1;1", 0)],
                [true, true],
            ),
        ] {
            assert_eq!(are_in_force(&lines), in_force, "{lines:?}");
        }
    }

    #[test]
    fn a_trust_repeats_only_one_of_as_many_uses_from_no_later_a_date() {
        let trusted = |uses, not_before| rule(1, 1, Some(7), uses, not_before);
        for (lines, in_force) in [
            ([trusted("1;0;1", 5), trusted("1;0;1", 5)], [true, false]),
            ([trusted("1;0;1", 5), trusted("0;0;1", 6)], [true, false]),
            ([trusted("1;0;1", 5), trusted("1;0;1", 4)], [true, true]),
            ([trusted("1;0;1", 5), trusted("1;1;0", 5)], [true, true]),
            ([trusted("1;0;0", 5), trusted("0;1;0", 5)], [true, true]),
            (
                [trusted("1;1;1", 5), rule(1, 1, Some(8), "1;1;1", 5)],
                [true, true],
            ),
            (
                [trusted("1;1;1", 5), rule(1, 1, None, "1;1;1", 5)],
                [true, true],
            ),
            (
                [trusted("1;1;1", 5), rule(1, 2, Some(7), "1;1;1", 5)],
                [true, true],
            ),
        ] {
            assert_eq!(are_in_force(&lines), in_force, "{lines:?}");
        }
    }

    #[test]
    fn a_trust_no_later_one_covers_stays_known() {
        let trusted = |uses, not_before| rule(1, 1, Some(7), uses, not_before);
        assert_eq!(
            are_in_force(&[
                trusted("1;0;0", 5),
                trusted("0;1;0", 5),
                trusted("1;0;0", 6),
                trusted("0;1;0", 6),
            ]),
            [true, true, false, false]
        );
    }
}
