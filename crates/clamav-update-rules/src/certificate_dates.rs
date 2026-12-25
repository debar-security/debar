use std::fmt;
use std::time::Duration;

use der::DateTime;
use x509_cert::Certificate;

pub const ALLOW_EXPIRED_SETTING: &str = "update.allow-expired-database-certificates";
pub const ALLOW_EXPIRED_COMPILER_OPTION: &str = "--allow-expired-database-certificates";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabaseValidityMoment {
    pub seconds_since_the_epoch: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiredCertificates {
    Refuse,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CertificateDatesRule {
    pub moment: DatabaseValidityMoment,
    pub expired: ExpiredCertificates,
}

impl CertificateDatesRule {
    pub const NO_CERTIFICATE_IS_VALID: Self = Self {
        moment: DatabaseValidityMoment {
            seconds_since_the_epoch: i64::MIN,
        },
        expired: ExpiredCertificates::Refuse,
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutOfDateBecause {
    NotValidYet,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfDateCertificate {
    holder: String,
    valid_from: DateTime,
    valid_until: DateTime,
    judged_at: DatabaseValidityMoment,
    because: OutOfDateBecause,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseAllowedOutOfDate {
    pub file: String,
    pub certificate: OutOfDateCertificate,
}

impl fmt::Display for DatabaseAllowedOutOfDate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} is used all the same, though {}",
            self.file, self.certificate
        )
    }
}

impl OutOfDateCertificate {
    pub(crate) fn found_in(
        certificate: &Certificate,
        judged_at: DatabaseValidityMoment,
    ) -> Option<Self> {
        let validity = &certificate.tbs_certificate.validity;
        let valid_from = validity.not_before.to_date_time();
        let valid_until = validity.not_after.to_date_time();
        let because = if judged_at.is_before(valid_from) {
            OutOfDateBecause::NotValidYet
        } else if judged_at.is_after(valid_until) {
            OutOfDateBecause::Expired
        } else {
            return None;
        };
        Some(Self {
            holder: certificate.tbs_certificate.subject.to_string(),
            valid_from,
            valid_until,
            judged_at,
            because,
        })
    }

    pub(crate) fn write_refusal(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{self}; if that clock is wrong, set it right and try again; to use such a database all the same, turn on {ALLOW_EXPIRED_SETTING} ({ALLOW_EXPIRED_COMPILER_OPTION} for debar-compiler)"
        )
    }
}

impl DatabaseValidityMoment {
    fn is_before(self, date: DateTime) -> bool {
        u64::try_from(self.seconds_since_the_epoch)
            .map_or(true, |seconds| seconds < date.unix_duration().as_secs())
    }

    fn is_after(self, date: DateTime) -> bool {
        u64::try_from(self.seconds_since_the_epoch)
            .is_ok_and(|seconds| seconds > date.unix_duration().as_secs())
    }
}

impl fmt::Display for DatabaseValidityMoment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let date = u64::try_from(self.seconds_since_the_epoch)
            .ok()
            .and_then(|seconds| DateTime::from_unix_duration(Duration::from_secs(seconds)).ok());
        match date {
            Some(date) => write!(formatter, "{date}"),
            None => write!(
                formatter,
                "{} seconds from 1970-01-01T00:00:00Z",
                self.seconds_since_the_epoch
            ),
        }
    }
}

impl fmt::Display for OutOfDateCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let because = match self.because {
            OutOfDateBecause::NotValidYet => "is not valid yet",
            OutOfDateBecause::Expired => "has expired",
        };
        write!(
            formatter,
            "it is signed with a certificate that {because}: that of {}, valid from {} until {}, while this machine's clock says {}",
            self.holder, self.valid_from, self.valid_until, self.judged_at
        )
    }
}
