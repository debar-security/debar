use debar_matching::CertificateUses;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    CodeSigning,
    TimeStamping,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grant {
    CodeSigning,
    TimeStamping,
    Both,
}

impl Grant {
    pub const fn of(uses: CertificateUses) -> Option<Self> {
        match (uses.code_signing, uses.time_stamping) {
            (true, true) => Some(Self::Both),
            (true, false) => Some(Self::CodeSigning),
            (false, true) => Some(Self::TimeStamping),
            (false, false) => None,
        }
    }

    pub const fn within(self, limits: Self) -> Option<Self> {
        match (self, limits) {
            (Self::Both, grant) | (grant, Self::Both) => Some(grant),
            (Self::CodeSigning, Self::CodeSigning) => Some(Self::CodeSigning),
            (Self::TimeStamping, Self::TimeStamping) => Some(Self::TimeStamping),
            (Self::CodeSigning, Self::TimeStamping) | (Self::TimeStamping, Self::CodeSigning) => {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PossibleGrants {
    code_signing_alone: bool,
    time_stamping_alone: bool,
    both: bool,
}

impl PossibleGrants {
    pub const fn include(&mut self, grant: Grant) {
        match grant {
            Grant::CodeSigning => self.code_signing_alone = true,
            Grant::TimeStamping => self.time_stamping_alone = true,
            Grant::Both => self.both = true,
        }
    }

    pub const fn includes(self, grant: Grant) -> bool {
        match grant {
            Grant::CodeSigning => self.code_signing_alone,
            Grant::TimeStamping => self.time_stamping_alone,
            Grant::Both => self.both,
        }
    }

    pub const fn one_allows(self, purpose: Purpose) -> bool {
        self.both
            || match purpose {
                Purpose::CodeSigning => self.code_signing_alone,
                Purpose::TimeStamping => self.time_stamping_alone,
            }
    }

    pub const fn every_one_allows(self, purpose: Purpose) -> bool {
        self.one_allows(purpose)
            && !match purpose {
                Purpose::CodeSigning => self.time_stamping_alone,
                Purpose::TimeStamping => self.code_signing_alone,
            }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TrustedPurposes {
    code_signing: bool,
    time_stamping: bool,
}

impl TrustedPurposes {
    pub const fn of(uses: CertificateUses) -> Self {
        Self {
            code_signing: uses.code_signing,
            time_stamping: uses.time_stamping,
        }
    }

    pub const fn include(self, purpose: Purpose) -> bool {
        match purpose {
            Purpose::CodeSigning => self.code_signing,
            Purpose::TimeStamping => self.time_stamping,
        }
    }

    pub const fn are_none(self) -> bool {
        !self.code_signing && !self.time_stamping
    }

    pub const fn within(self, limits: Self) -> Self {
        Self {
            code_signing: self.code_signing && limits.code_signing,
            time_stamping: self.time_stamping && limits.time_stamping,
        }
    }

    pub const fn beyond(self, held: Self) -> Self {
        Self {
            code_signing: self.code_signing && !held.code_signing,
            time_stamping: self.time_stamping && !held.time_stamping,
        }
    }

    pub const fn together_with(self, others: Self) -> Self {
        Self {
            code_signing: self.code_signing || others.code_signing,
            time_stamping: self.time_stamping || others.time_stamping,
        }
    }

    pub const fn that_every_grant_allows(grants: PossibleGrants) -> Self {
        Self {
            code_signing: grants.every_one_allows(Purpose::CodeSigning),
            time_stamping: grants.every_one_allows(Purpose::TimeStamping),
        }
    }
}
