use crate::report::{LayerId, MadeOrder, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alerting {
    Strong,
    PotentiallyUnwanted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Repeats {
    EachTime,
    OncePerPass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Alert {
    pub(crate) name: String,
    pub(crate) alerting: Alerting,
    pub(crate) layer: LayerId,
    pub(crate) object: LayerId,
    pub(crate) made: MadeOrder,
    pub(crate) last_made: MadeOrder,
}

#[derive(Debug, Default)]
pub(crate) struct Evidence {
    once_in_this_pass: Vec<Alert>,
    recorded: Vec<Alert>,
}

impl Evidence {
    pub(crate) fn begin_a_pass(&mut self) {
        self.recorded.append(&mut self.once_in_this_pass);
    }

    pub(crate) fn made_again_in_this_pass(
        &mut self,
        name: &str,
        alerting: Alerting,
        made: MadeOrder,
    ) -> bool {
        let Some(alert) = self
            .once_in_this_pass
            .iter_mut()
            .find(|alert| alert.alerting == alerting && alert.name == name)
        else {
            return false;
        };
        alert.last_made = made;
        true
    }

    pub(crate) fn record(&mut self, alert: Alert, repeats: Repeats) {
        match repeats {
            Repeats::EachTime => self.recorded.push(alert),
            Repeats::OncePerPass => self.once_in_this_pass.push(alert),
        }
    }

    pub(crate) fn merge(&mut self, nested: Self) {
        self.recorded.extend(nested.once_in_this_pass);
        self.recorded.extend(nested.recorded);
    }

    pub(crate) fn alerts_recorded(&self) -> usize {
        self.once_in_this_pass
            .len()
            .saturating_add(self.recorded.len())
    }

    pub(crate) fn clear(&mut self) {
        self.once_in_this_pass.clear();
        self.recorded.clear();
    }

    pub(crate) fn verdict(&self) -> Verdict {
        if self.holds(Alerting::Strong) {
            Verdict::StrongIndicator
        } else if self.holds(Alerting::PotentiallyUnwanted) {
            Verdict::PotentiallyUnwanted
        } else {
            Verdict::NothingFound
        }
    }

    pub(crate) fn potentially_unwanted_as_made(&self) -> Vec<&Alert> {
        let mut unwanted: Vec<&Alert> = self
            .alerts()
            .filter(|alert| alert.alerting == Alerting::PotentiallyUnwanted)
            .collect();
        unwanted.sort_by_key(|alert| alert.made);
        unwanted
    }

    fn alerts(&self) -> impl Iterator<Item = &Alert> {
        self.once_in_this_pass.iter().chain(&self.recorded)
    }

    fn holds(&self, alerting: Alerting) -> bool {
        self.alerts().any(|alert| alert.alerting == alerting)
    }
}
