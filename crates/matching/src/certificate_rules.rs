use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust, Image, ImageError,
    Indicator, SectionKind,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedCertificate {
    pub subject: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
    pub serial: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
    pub modulus: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDetection {
    pub name: String,
    pub indicator: Indicator,
}

pub struct BlockingRules {
    newest_first: Vec<CertificateRule>,
}

impl BlockingRules {
    pub fn of(image: &Image<'_>) -> Result<Self, ImageError> {
        let Some(rules) = image.certificate_rules()? else {
            return Ok(Self {
                newest_first: Vec::new(),
            });
        };
        let newest_first = rules
            .rules()
            .filter(|rule| {
                rule.as_ref()
                    .map_or(true, |rule| rule.trust == CertificateTrust::Blocked)
            })
            .collect::<Result<_, _>>()
            .map_err(|_| ImageError::CarriedSectionMalformed(SectionKind::CertificateRules))?;
        Ok(Self { newest_first })
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.newest_first.is_empty()
    }

    #[must_use]
    pub fn blocked_by(&self, certificate: &EmbeddedCertificate) -> Option<usize> {
        self.newest_first
            .iter()
            .position(|rule| blocks(rule, certificate))
    }
}

#[derive(Debug, Default)]
pub struct BlockedCertificates {
    rules_last_seen_first: Vec<usize>,
}

impl BlockedCertificates {
    pub fn saw(&mut self, rules: &BlockingRules, certificate: &EmbeddedCertificate) {
        let Some(rule) = rules.blocked_by(certificate) else {
            return;
        };
        self.rules_last_seen_first.retain(|seen| *seen != rule);
        self.rules_last_seen_first.insert(0, rule);
    }

    #[must_use]
    pub fn detections(self, rules: &BlockingRules) -> Vec<CertificateDetection> {
        self.rules_last_seen_first
            .into_iter()
            .filter_map(|rule| rules.newest_first.get(rule))
            .map(|rule| CertificateDetection {
                name: rule.reported_name.clone(),
                indicator: rule.indicator,
            })
            .collect()
    }
}

fn blocks(rule: &CertificateRule, certificate: &EmbeddedCertificate) -> bool {
    rule.subject == certificate.subject
        && without_leading_zeros(&rule.modulus) == without_leading_zeros(&certificate.modulus)
        && (!rule.compares_serial || rule.serial == certificate.serial)
}

fn without_leading_zeros(number: &[u8]) -> &[u8] {
    let first_significant = number
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(number.len());
    number.get(first_significant..).unwrap_or_default()
}
