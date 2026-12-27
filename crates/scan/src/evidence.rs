use crate::report::Verdict;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alerting {
    Strong,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Repeats {
    EachTime,
    OnceUntilTheNextPass,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Evidence {
    strong: bool,
    potentially_unwanted: bool,
}

impl Evidence {
    pub(crate) const fn record(&mut self, alerting: Alerting) {
        match alerting {
            Alerting::Strong => self.strong = true,
            Alerting::PotentiallyUnwanted => self.potentially_unwanted = true,
        }
    }

    pub(crate) const fn merge(&mut self, child: Self) {
        self.strong |= child.strong;
        self.potentially_unwanted |= child.potentially_unwanted;
    }

    pub(crate) const fn holds_any(self) -> bool {
        self.strong || self.potentially_unwanted
    }

    pub(crate) const fn clear(&mut self) {
        self.strong = false;
        self.potentially_unwanted = false;
    }

    pub(crate) const fn verdict(self) -> Verdict {
        if self.strong {
            Verdict::StrongIndicator
        } else if self.potentially_unwanted {
            Verdict::PotentiallyUnwanted
        } else {
            Verdict::NothingFound
        }
    }
}
