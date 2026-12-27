use debar_image::{
    CERTIFICATE_KEY_IDENTIFIER_LENGTH, CertificateRule, CertificateTrust, Image, ImageError,
    Indicator, SecondsSinceTheEpoch, SectionKind,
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
        rules_newest_first(image).map(Self::among_newest_first)
    }

    pub fn among_newest_first(rules: impl IntoIterator<Item = CertificateRule>) -> Self {
        Self {
            newest_first: rules
                .into_iter()
                .filter(|rule| rule.trust == CertificateTrust::Blocked)
                .collect(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.newest_first.len()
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
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules_last_seen_first.is_empty()
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateUses {
    pub code_signing: bool,
    pub time_stamping: bool,
    pub certificate_signing: bool,
}

impl CertificateUses {
    #[must_use]
    pub const fn within(self, allowed: Self) -> bool {
        (!self.code_signing || allowed.code_signing)
            && (!self.time_stamping || allowed.time_stamping)
            && (!self.certificate_signing || allowed.certificate_signing)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustingRule {
    pub subject: [u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH],
    pub serial: Option<[u8; CERTIFICATE_KEY_IDENTIFIER_LENGTH]>,
    pub modulus: Vec<u8>,
    pub exponent: u32,
    pub uses: CertificateUses,
    pub not_before: SecondsSinceTheEpoch,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustingRules {
    newest_first: Vec<TrustingRule>,
}

impl TrustingRules {
    pub fn of(image: &Image<'_>) -> Result<Self, ImageError> {
        rules_newest_first(image).map(Self::among_newest_first)
    }

    pub fn among_newest_first(rules: impl IntoIterator<Item = CertificateRule>) -> Self {
        let newest_first = rules
            .into_iter()
            .filter(|rule| rule.trust == CertificateTrust::Trusted)
            .map(|rule| TrustingRule {
                subject: rule.subject,
                serial: rule.compares_serial.then_some(rule.serial),
                modulus: without_leading_zeros(&rule.modulus).to_vec(),
                exponent: rule.exponent,
                uses: CertificateUses {
                    code_signing: rule.code_signing,
                    time_stamping: rule.time_stamping,
                    certificate_signing: rule.certificate_signing,
                },
                not_before: SecondsSinceTheEpoch(rule.not_before),
            })
            .collect();
        Self { newest_first }
    }

    #[must_use]
    pub const fn listed_newest_first(newest_first: Vec<TrustingRule>) -> Self {
        Self { newest_first }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.newest_first.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.newest_first.len()
    }

    pub fn newest_first(&self) -> impl Iterator<Item = &TrustingRule> {
        self.newest_first.iter()
    }
}

fn rules_newest_first(image: &Image<'_>) -> Result<Vec<CertificateRule>, ImageError> {
    let Some(rules) = image.certificate_rules()? else {
        return Ok(Vec::new());
    };
    rules
        .rules()
        .collect::<Result<_, _>>()
        .map_err(|_| ImageError::CarriedSectionMalformed(SectionKind::CertificateRules))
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
